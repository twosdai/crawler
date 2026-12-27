rule dropper_download_exec
{
    strings:
        $fetch = /(curl|wget|tftp)[^\n]{0,200}https?:\/\/[^\n]{0,200}(\|[ \t]*(ba)?sh|chmod[ \t]+\+x)/ nocase
    condition:
        $fetch
}

rule cryptominer_stratum
{
    strings:
        $stratum = "stratum+tcp://" nocase
        $xmrig = "xmrig" nocase
        $cryptonight = "cryptonight" nocase
    condition:
        any of them
}

rule persistence_cron_or_ssh
{
    strings:
        $cron = "/etc/cron"
        $keys = "authorized_keys"
        $rclocal = "/etc/rc.local"
    condition:
        any of them
}

rule crawler_test_fixture
{
    strings:
        $marker = "CRAWLER-HARMLESS-FIXTURE"
    condition:
        $marker
}
