// Headless: decompile functions at given addresses; "vt:ADDR[:N]" decompiles the first N (default 8) slots of the
// vftable at ADDR. Args: output dir, then addresses (hex).
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import java.io.*;

public class DecompAddr extends GhidraScript {
    DecompInterface di;
    File out;

    void dump(Address a, String tag) throws Exception {
        Function f = getFunctionAt(a);
        if (f == null) f = createFunction(a, null);
        if (f == null) { println("no function at " + a); return; }
        DecompileResults r = di.decompileFunction(f, 120, monitor);
        try (PrintWriter w = new PrintWriter(new File(out, tag + "_" + f.getName() + ".c"))) {
            w.println(r.decompileCompleted() ? r.getDecompiledFunction().getC() : "// decompile failed");
        }
    }

    public void run() throws Exception {
        String[] a = getScriptArgs();
        out = new File(a[0]);
        out.mkdirs();
        di = new DecompInterface();
        di.openProgram(currentProgram);
        Memory mem = currentProgram.getMemory();
        for (int i = 1; i < a.length; i++) {
            if (a[i].startsWith("vt:")) {
                String[] p = a[i].split(":");
                Address vt = toAddr(Long.parseLong(p[1], 16));
                int n = p.length > 2 ? Integer.parseInt(p[2]) : 8;
                for (int k = 0; k < n; k++) {
                    long t = mem.getInt(vt.add(4L * k)) & 0xffffffffL;
                    MemoryBlock b = mem.getBlock(toAddr(t));
                    if (b == null || !b.isExecute()) break;
                    dump(toAddr(t), String.format("vt%s_slot%02d", p[1], k));
                }
            } else {
                dump(toAddr(Long.parseLong(a[i], 16)), "fn");
            }
        }
        println("done");
    }
}
