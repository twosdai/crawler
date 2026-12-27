// Writes the decompiled C of every non-external function to the path given as the first argument,
// and one JSON object per function (name, address, callees, code) to the second.
import java.io.PrintWriter;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeSet;

import com.google.gson.Gson;
import com.google.gson.JsonObject;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class ExportDecompiledC extends GhidraScript {
    private static final long MAX_CHARS = 512 * 1024;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2) {
            throw new IllegalArgumentException("usage: ExportDecompiledC.java <output> <functions>");
        }
        Map<String, Integer> names = new HashMap<>();
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            names.merge(function.getName(), 1, Integer::sum);
        }
        Gson gson = new Gson();
        DecompInterface decompiler = new DecompInterface();
        try (PrintWriter out = new PrintWriter(args[0], "UTF-8");
                PrintWriter functions = new PrintWriter(args[1], "UTF-8")) {
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException(decompiler.getLastMessage());
            }
            long written = 0;
            for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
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
                String code = result.getDecompiledFunction().getC();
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
                functions.println(gson.toJson(record));
            }
        } finally {
            decompiler.dispose();
        }
    }

    private static String uniqueName(Function function, Map<String, Integer> names) {
        String name = function.getName();
        if (function.isExternal() || names.getOrDefault(name, 0) < 2) {
            return name;
        }
        return name + "@" + function.getEntryPoint();
    }
}
