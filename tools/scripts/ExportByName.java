// Headless: decompile every function whose (demangled) name contains the given substring.
// Args: output dir, substring.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import java.io.*;

public class ExportByName extends GhidraScript {
    public void run() throws Exception {
        String[] a = getScriptArgs();
        File out = new File(a[0]);
        out.mkdirs();
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        int n = 0;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            String full = f.getName(true);
            if (!full.contains(a[1])) continue;
            DecompileResults r = di.decompileFunction(f, 120, monitor);
            String safe = full.replaceAll("[^A-Za-z0-9_]+", "_");
            try (PrintWriter w = new PrintWriter(new File(out, safe + "_" + f.getEntryPoint() + ".c"))) {
                w.println("// " + full + " @ " + f.getEntryPoint());
                w.println(r.decompileCompleted() ? r.getDecompiledFunction().getC() : "// decompile failed");
            }
            n++;
        }
        println("exported " + n);
    }
}
