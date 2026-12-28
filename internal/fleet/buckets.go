package fleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
)

var backendKey = regexp.MustCompile(`(?m)^\s*key\s*=\s*("[^"\r\n]+")\s*$`)

func (w workspace) requireState(ctx context.Context) error {
	config, err := w.read("backend.hcl")
	if err != nil {
		return err
	}
	matches := backendKey.FindAllSubmatch(config, -1)
	if len(matches) != 1 {
		return errors.New("cannot determine backend state key; refusing to delete recovery data")
	}
	key, err := strconv.Unquote(string(matches[0][1]))
	if err != nil {
		return errors.New("invalid backend state key; refusing to delete recovery data")
	}
	if _, err := w.s3(ctx, "Check current OpenTofu state object", "head-object", "--bucket", stateBucket, "--key="+key); err != nil {
		return fmt.Errorf("state object missing or unreadable; refusing to delete recovery data: %w", err)
	}
	return nil
}

func (w workspace) s3(ctx context.Context, label string, args ...string) ([]byte, error) {
	return w.step(ctx, label, command{name: "aws", env: w.backendEnv(),
		args: append([]string{"--region", region, "--endpoint-url", endpoint, "--output", "json", "s3api"}, args...)})
}

func (w workspace) createBuckets(ctx context.Context) error {
	found, err := w.readBuckets(ctx)
	if err != nil {
		return err
	}
	for _, name := range []string{stateBucket, objectBucket} {
		if w.exists(name) {
			if !found[name] {
				return fmt.Errorf("managed bucket %s is missing; refusing to replace deployment data", name)
			}
			continue
		}
		if found[name] {
			return fmt.Errorf("bucket %s already exists but is not tracked by this workspace", name)
		}
		if _, err := w.s3(ctx, "Create "+name, "create-bucket", "--bucket", name); err != nil {
			return err
		}
		if err := w.write(name, nil); err != nil {
			return err
		}
	}
	_, err = w.s3(ctx, "Enable state bucket versioning", "put-bucket-versioning", "--bucket", stateBucket, "--versioning-configuration", "Status=Enabled")
	return err
}

type objectVersion struct {
	Key       string
	VersionId string
}

func (w workspace) readBuckets(ctx context.Context) (map[string]bool, error) {
	b, err := w.s3(ctx, "Read deployment buckets", "list-buckets")
	if err != nil {
		return nil, err
	}
	var result struct{ Buckets []struct{ Name string } }
	if err := decodeS3(b, &result); err != nil {
		return nil, errors.New("invalid S3 bucket list")
	}
	found := make(map[string]bool)
	for _, bucket := range result.Buckets {
		found[bucket.Name] = true
	}
	return found, nil
}

func decodeS3(b []byte, result any) error {
	if len(bytes.TrimSpace(b)) == 0 {
		return nil
	}
	return json.Unmarshal(b, result)
}

func (w workspace) purge(ctx context.Context, bucket string) error {
	for {
		b, err := w.s3(ctx, "List multipart uploads: "+bucket, "list-multipart-uploads", "--bucket", bucket, "--no-paginate")
		if err != nil {
			return err
		}
		var uploads struct {
			Uploads     []struct{ Key, UploadId string }
			IsTruncated bool
		}
		if err := decodeS3(b, &uploads); err != nil || (uploads.IsTruncated && len(uploads.Uploads) == 0) {
			return errors.New("invalid S3 multipart listing")
		}
		for _, upload := range uploads.Uploads {
			if _, err := w.s3(ctx, "Abort multipart upload: "+bucket, "abort-multipart-upload", "--bucket", bucket,
				"--key="+upload.Key, "--upload-id="+upload.UploadId); err != nil {
				return err
			}
		}
		if !uploads.IsTruncated {
			break
		}
	}
	for {
		b, err := w.s3(ctx, "List object versions: "+bucket, "list-object-versions", "--bucket", bucket, "--no-paginate")
		if err != nil {
			return err
		}
		var result struct {
			Versions, DeleteMarkers []objectVersion
			IsTruncated             bool
		}
		if err := decodeS3(b, &result); err != nil {
			return errors.New("invalid S3 version listing")
		}
		objects := append(result.Versions, result.DeleteMarkers...)
		if len(objects) == 0 {
			if result.IsTruncated {
				return errors.New("empty truncated version listing")
			}
			break
		}
		data, err := json.Marshal(map[string]any{"Objects": objects, "Quiet": true})
		if err != nil {
			return err
		}
		if err := w.write("delete-versions.json", data); err != nil {
			return err
		}
		b, err = w.s3(ctx, "Delete object versions: "+bucket, "delete-objects", "--bucket", bucket, "--delete", "file://"+w.path("delete-versions.json"))
		if err != nil {
			return err
		}
		var deleted struct{ Errors []json.RawMessage }
		if err := decodeS3(b, &deleted); err != nil || len(deleted.Errors) != 0 {
			return errors.New("S3 did not confirm deletion of all requested versions")
		}
	}
	_, err := w.s3(ctx, "Delete "+bucket, "delete-bucket", "--bucket", bucket)
	return err
}

func (w workspace) down(ctx context.Context) error {
	if err := w.write("teardown-started", nil); err != nil {
		return err
	}
	if w.exists(stateBucket) || w.exists(objectBucket) {
		found, err := w.readBuckets(ctx)
		if err != nil {
			return err
		}
		if w.exists("apply-started") && !w.exists("destroy-complete") {
			if !found[stateBucket] || !w.exists("backend.hcl") || !w.exists("terraform.tfvars.json") {
				return errors.New("deployment state or inputs missing; refusing to delete recovery data")
			}
			if err := w.requireState(ctx); err != nil {
				return err
			}
			if err := w.init(ctx); err != nil {
				return err
			}
			if err := w.change(ctx, "destroy"); err != nil {
				return err
			}
			if err := w.write("destroy-complete", nil); err != nil {
				return err
			}
		}
		for _, bucket := range []string{objectBucket, stateBucket} {
			if w.exists(bucket) && found[bucket] {
				if err := w.purge(ctx, bucket); err != nil {
					return err
				}
			}
		}
	}
	if w.exists("apply-started") && !w.exists("destroy-complete") {
		return errors.New("managed state marker missing; refusing to remove recovery data")
	}
	if w.exists("tunnel-owned") {
		if _, err := os.Stat("/sys/class/net/" + tunnel); err == nil {
			if _, err := w.step(ctx, "Stop the operator WireGuard tunnel", command{name: "sudo", args: []string{"-n", "wg-quick", "down", w.path(tunnel + ".conf")}}); err != nil {
				return err
			}
		}
	}
	if err := os.RemoveAll(w.c.dir); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(w.out, "Fleet teardown complete; workspace removed")
	return nil
}
