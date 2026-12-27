// Writes the decompiled C of every non-external function to the path given as the first argument.
import java.io.PrintWriter;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class ExportDecompiledC extends GhidraScript {
    private static final long MAX_CHARS = 512 * 1024;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("usage: ExportDecompiledC.java <output>");
        }
        DecompInterface decompiler = new DecompInterface();
        try (PrintWriter out = new PrintWriter(args[0], "UTF-8")) {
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
            }
        } finally {
            decompiler.dispose();
        }
    }
}
