// Headless: find code that uses ICQ DB signature constants via raw address immediates (no Ghidra reference),
// including addresses up to 32 bytes before a signature (signature embedded in a larger struct/table).
// Decompiles each containing function into the output directory (first script argument), with index.tsv.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import java.io.*;
import java.util.*;

public class FindSigUses extends GhidraScript {
    byte[] hex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return b;
    }

    public void run() throws Exception {
        File out = new File(getScriptArgs()[0]);
        out.mkdirs();
        Memory mem = currentProgram.getMemory();
        Map<Function, String> todo = new LinkedHashMap<>();
        for (String s : new String[]{"23a3dbdfb8d1118a6500600871a391", "3bc15c5c95d3118dd700104b06462e"}) {
            byte[] pat = hex(s);
            Address a = mem.findBytes(currentProgram.getMinAddress(), pat, null, true, monitor);
            while (a != null) {
                Address start = a.subtract(1);
                int type = mem.getByte(start) & 0xff;
                for (int back = 0; back <= 32; back++) {
                    long target = start.getOffset() - back;
                    byte[] le = {(byte) target, (byte) (target >> 8), (byte) (target >> 16), (byte) (target >> 24)};
                    for (MemoryBlock blk : mem.getBlocks()) {
                        if (!blk.isExecute()) continue;
                        Address h = mem.findBytes(blk.getStart(), blk.getEnd(), le, null, true, monitor);
                        while (h != null) {
                            Function f = getFunctionContaining(h);
                            String why = String.format("sig %02X (start-%d) imm @ %s", type, back, h);
                            if (f != null) todo.merge(f, why, (x, y) -> x + "; " + y);
                            else println("no function at " + h + " for " + why);
                            h = mem.findBytes(h.add(1), blk.getEnd(), le, null, true, monitor);
                        }
                    }
                }
                a = mem.findBytes(a.add(1), pat, null, true, monitor);
            }
        }
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        try (PrintWriter idx = new PrintWriter(new File(out, "index.tsv"))) {
            idx.println("function\taddress\treason");
            for (Map.Entry<Function, String> e : todo.entrySet()) {
                Function f = e.getKey();
                DecompileResults res = di.decompileFunction(f, 120, monitor);
                try (PrintWriter w = new PrintWriter(new File(out, f.getName() + "_" + f.getEntryPoint() + ".c"))) {
                    w.println("// " + e.getValue());
                    w.println(res.decompileCompleted() ? res.getDecompiledFunction().getC() : "// decompile failed: " + res.getErrorMessage());
                }
                idx.println(f.getName() + "\t" + f.getEntryPoint() + "\t" + e.getValue());
            }
        }
        println("functions using signatures: " + todo.size());
    }
}
