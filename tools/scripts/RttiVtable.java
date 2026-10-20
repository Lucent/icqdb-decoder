// Headless: locate a class's vftable(s) through MSVC RTTI (name -> TypeDescriptor -> CompleteObjectLocator ->
// vftable) and decompile the first N slots. Args: output dir, class name (as in ".?AV<name>@@"), N.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import java.io.*;

public class RttiVtable extends GhidraScript {
    Address findPat(Address start, byte[] pat) throws Exception {
        return currentProgram.getMemory().findBytes(start, pat, null, true, monitor);
    }

    byte[] le(long v) { return new byte[]{(byte) v, (byte) (v >> 8), (byte) (v >> 16), (byte) (v >> 24)}; }

    public void run() throws Exception {
        String[] a = getScriptArgs();
        File out = new File(a[0]);
        out.mkdirs();
        int n = Integer.parseInt(a[2]);
        Memory mem = currentProgram.getMemory();
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        Address s = findPat(currentProgram.getMinAddress(), (".?AV" + a[1] + "@@\0").getBytes("ASCII"));
        if (s == null) { println("name not found"); return; }
        Address td = s.subtract(8);
        for (Address col = findPat(currentProgram.getMinAddress(), le(td.getOffset())); col != null;
             col = findPat(col.add(1), le(td.getOffset()))) {
            Address c = col.subtract(12);                       // COL: sig, offset, cdOffset, pTypeDescriptor
            if (mem.getInt(c) != 0) continue;
            for (Address p = findPat(currentProgram.getMinAddress(), le(c.getOffset())); p != null; p = findPat(p.add(1), le(c.getOffset()))) {
                Address vt = p.add(4);
                println("vftable " + vt + " (COL " + c + ", offset " + mem.getInt(c.add(4)) + ")");
                for (int k = 0; k < n; k++) {
                    long t = mem.getInt(vt.add(4L * k)) & 0xffffffffL;
                    Address ta = toAddr(t);
                    MemoryBlock b = mem.getBlock(ta);
                    if (b == null || !b.isExecute()) break;
                    Function f = getFunctionAt(ta);
                    if (f == null) f = createFunction(ta, null);
                    if (f == null) continue;
                    DecompileResults r = di.decompileFunction(f, 120, monitor);
                    try (PrintWriter w = new PrintWriter(new File(out, String.format("%s_%s_slot%02d_%s.c", a[1], vt, k, f.getName())))) {
                        w.println(r.decompileCompleted() ? r.getDecompiledFunction().getC() : "// decompile failed");
                    }
                }
            }
        }
    }
}
