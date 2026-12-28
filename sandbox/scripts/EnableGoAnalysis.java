import ghidra.app.script.GhidraScript;
import ghidra.app.util.bin.format.golang.rtti.GoRttiMapper;

public class EnableGoAnalysis extends GhidraScript {
    @Override
    public void run() {
        if (GoRttiMapper.isGolangProgram(currentProgram)) {
            setAnalysisOption(currentProgram, "Golang Symbols", "true");
            setAnalysisOption(currentProgram, "Golang Symbols.Output Source Info", "true");
            setAnalysisOption(currentProgram, "Golang Strings", "true");
        }
    }
}
