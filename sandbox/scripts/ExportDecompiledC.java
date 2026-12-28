// Writes the decompiled C of every non-external function to the path given as the first argument,
// and one JSON object per function (name, address, callees, code) to the second.
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import com.google.gson.Gson;
import com.google.gson.JsonObject;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.PrettyPrinter;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;

public class ExportDecompiledC extends GhidraScript {
    private static final long MAX_CHARS = 512 * 1024;
    private static final String GO_INFO = "Golang function info: ";
    private static final String GO_NAME = "Golang original name: ";
    private static final String GO_SOURCE = "Golang source: ";

    private record GoInfo(String name, String pkg, String file, int line, String method) {
        boolean fromStdSource(String stdRoot, Set<String> knownStdPackages) {
            if (pkg.equals("main")) {
                return false;
            }
            if (pkg.equals("runtime") || (!stdRoot.isEmpty() && file.startsWith(stdRoot))) {
                return true;
            }
            if (!file.startsWith(pkg + "/")) {
                return false;
            }
            return knownStdPackages.contains(pkg) || pkg.startsWith("internal/")
                || pkg.startsWith("runtime/internal/") || pkg.startsWith("vendor/golang.org/x/");
        }
    }

    private record RecoveredFunction(long address, String name, String file, int line) {}

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 4) {
            throw new IllegalArgumentException("usage: ExportDecompiledC.java <output> <functions> <Go symbols> <unpacked>");
        }
        Map<String, Integer> names = new HashMap<>();
        Map<Function, GoInfo> goInfo = new HashMap<>();
        List<Function> ordered = new ArrayList<>();
        String stdRoot = "";
        Gson gson = new Gson();
        String suffix = Boolean.parseBoolean(args[3]) ? " (UPX unpacked)" : "";
        Set<String> knownStdPackages = new HashSet<>(Files.readAllLines(Path.of("/opt/crawler/go-stdlib.txt")));
        Map<Address, GoInfo> fallback = applyFallback(gson, Path.of(args[2]), suffix, knownStdPackages);
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            names.merge(function.getName(), 1, Integer::sum);
            ordered.add(function);
            GoInfo info = readGoInfo(function, suffix);
            if (info == null) {
                info = fallback.get(function.getEntryPoint());
            }
            if (info != null) {
                goInfo.put(function, info);
                if (info.name().equals("runtime.main") && info.file().endsWith("/src/runtime/proc.go")) {
                    stdRoot = info.file().substring(0, info.file().length() - "runtime/proc.go".length());
                }
            }
        }
        Set<String> stdPackages = new HashSet<>();
        for (GoInfo info : goInfo.values()) {
            if (!info.pkg().isEmpty() && info.fromStdSource(stdRoot, knownStdPackages)) {
                stdPackages.add(info.pkg());
            }
        }
        DecompInterface decompiler = new DecompInterface();
        if (!goInfo.isEmpty()) {
            ordered.sort(Comparator.comparingInt(f -> priority(goInfo.get(f), stdPackages)));
            DecompileOptions goOptions = new DecompileOptions();
            goOptions.setNamespaceStrategy(DecompileOptions.NamespaceStrategy.Never);
            decompiler.setOptions(goOptions);
        }
        try (PrintWriter out = new PrintWriter(args[0], "UTF-8");
                PrintWriter functions = new PrintWriter(args[1], "UTF-8")) {
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException(decompiler.getLastMessage());
            }
            long written = 0;
            for (Function function : ordered) {
                if (monitor.isCancelled() || written >= MAX_CHARS) {
                    break;
                }
                if (function.isThunk()) {
                    continue;
                }
                DecompileResults result = decompiler.decompileFunction(function, 30, monitor);
                if (!result.decompileCompleted()) {
                    continue;
                }
                String code = goInfo.isEmpty()
                    ? result.getDecompiledFunction().getC()
                    : new PrettyPrinter(function, result.getCCodeMarkup(), null).print().getC();
                out.println(code);
                written += code.length();

                TreeSet<String> callees = new TreeSet<>();
                for (Function callee : function.getCalledFunctions(monitor)) {
                    Function target = callee.isThunk() ? callee.getThunkedFunction(true) : callee;
                    callees.add(uniqueName(target, names));
                }
                JsonObject record = new JsonObject();
                record.addProperty("name", uniqueName(function, names));
                record.addProperty("address", function.getEntryPoint().toString());
                record.add("callees", gson.toJsonTree(callees));
                record.addProperty("code", code);
                GoInfo info = goInfo.get(function);
                if (info != null) {
                    record.addProperty("recovered_name", info.name());
                    record.addProperty("package", info.pkg());
                    record.addProperty("source_file", info.file());
                    record.addProperty("source_line", info.line());
                    record.addProperty("standard_library", stdPackages.contains(info.pkg()));
                    record.addProperty("symbol_source", info.method());
                }
                functions.println(gson.toJson(record));
            }
        } finally {
            decompiler.dispose();
        }
    }

    private Map<Address, GoInfo> applyFallback(Gson gson, Path path, String suffix, Set<String> knownStdPackages) throws Exception {
        Map<Address, GoInfo> applied = new HashMap<>();
        if (!Files.isRegularFile(path)) {
            return applied;
        }
        try (var reader = Files.newBufferedReader(path)) {
            var data = gson.fromJson(reader, JsonObject.class);
            String method = data.get("method").getAsString() + suffix;
            long base = data.get("image_base").getAsLong();
            Address imageBase = currentProgram.getImageBase();
            Map<Address, GoInfo> recovered = new HashMap<>();
            for (var value : data.getAsJsonArray("functions")) {
                JsonObject raw = value.getAsJsonObject();
                RecoveredFunction f = gson.fromJson(raw, RecoveredFunction.class);
                if (Long.compareUnsigned(f.address(), base) < 0) {
                    continue;
                }
                Address addr = imageBase.add(f.address() - base);
                var block = currentProgram.getMemory().getBlock(addr);
                if (block != null && block.isExecute()) {
                    String pkg = raw.get("package").getAsString();
                    recovered.put(addr, new GoInfo(f.name(), pkg, f.file(), f.line(), method));
                }
            }
            String root = recovered.values().stream()
                .filter(info -> info.name().equals("runtime.main") && info.file().endsWith("/src/runtime/proc.go"))
                .map(info -> info.file().substring(0, info.file().length() - "runtime/proc.go".length()))
                .findFirst().orElse("");
            var entries = new ArrayList<>(recovered.entrySet());
            FunctionManager manager = currentProgram.getFunctionManager();
            entries.sort(Comparator.<Map.Entry<Address, GoInfo>>comparingInt(entry -> {
                if (manager.getFunctionAt(entry.getKey()) != null) {
                    return 0;
                }
                GoInfo info = entry.getValue();
                return info.pkg().equals("main") ? 1 : info.fromStdSource(root, knownStdPackages) ? 3 : 2;
            }).thenComparing(Map.Entry::getKey));
            int attempts = 0;
            for (var entry : entries) {
                monitor.checkCancelled();
                Address addr = entry.getKey();
                GoInfo info = entry.getValue();
                Function f = manager.getFunctionAt(addr);
                if (f != null && readGoInfo(f, suffix) != null) {
                    continue;
                }
                String label = SymbolUtilities.replaceInvalidChars(info.name(), true);
                try {
                    if (f == null) {
                        currentProgram.getSymbolTable().createLabel(addr, label, SourceType.IMPORTED);
                        if (attempts >= 512 || manager.getFunctionContaining(addr) != null) {
                            continue;
                        }
                        attempts++;
                        disassemble(addr);
                        f = createFunction(addr, label);
                    } else if (f.getSymbol().getSource() == SourceType.DEFAULT || f.getName().startsWith("FUN_")) {
                        f.setName(label, SourceType.IMPORTED);
                    }
                    if (f != null) {
                        applied.put(addr, info);
                    }
                } catch (InvalidInputException | DuplicateNameException ignored) {
                    // Skip individual names Ghidra cannot represent.
                }
            }
            println("Recovered " + applied.size() + " functions from " + method);
        }
        return applied;
    }

    private static int priority(GoInfo info, Set<String> stdPackages) {
        if (info == null) {
            return 2;
        }
        if (stdPackages.contains(info.pkg())) {
            return 3;
        }
        return info.pkg().equals("main") ? 0 : 1;
    }

    private static GoInfo readGoInfo(Function function, String suffix) {
        String comment = function.getComment();
        if (comment == null || !comment.contains(GO_INFO)) {
            return null;
        }
        String name = function.getName();
        String file = "";
        int line = 0;
        for (String text : comment.split("\\R")) {
            if (text.startsWith(GO_NAME)) {
                name = text.substring(GO_NAME.length());
            } else if (text.startsWith(GO_SOURCE)) {
                String location = text.substring(GO_SOURCE.length());
                int sep = location.lastIndexOf(':');
                if (sep > 0) {
                    try {
                        line = Math.max(0, Integer.parseInt(location.substring(sep + 1)));
                        file = location.substring(0, sep);
                    } catch (NumberFormatException ignored) {
                        // No usable source location.
                    }
                }
            }
        }
        String pkg = function.getParentNamespace().isGlobal() ? "" : function.getParentNamespace().getName();
        return new GoInfo(name, pkg, file, line, "Ghidra" + suffix);
    }

    private static String uniqueName(Function function, Map<String, Integer> names) {
        String name = function.getName();
        if (function.isExternal() || names.getOrDefault(name, 0) < 2) {
            return name;
        }
        return name + "@" + function.getEntryPoint();
    }
}
