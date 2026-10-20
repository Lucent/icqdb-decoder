// Headless: walk ICQCore's entry-type factory table (23 rows of {16-byte signature, factory pointer}), find each
// type's C++ class via the vftable its factory/constructor installs, and decompile every virtual method.
// Args: output dir, table address (hex), row count.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class TypeTable extends GhidraScript {
    DecompInterface di;

    String decomp(Function f) {
        DecompileResults r = di.decompileFunction(f, 120, monitor);
        return r.decompileCompleted() ? r.getDecompiledFunction().getC() : "// decompile failed: " + r.getErrorMessage() + "\n";
    }

    // class name from MSVC RTTI: vftable[-1] -> CompleteObjectLocator; COL+12 -> TypeDescriptor; name at TD+8
    String rttiName(Address vt) {
        try {
            Memory mem = currentProgram.getMemory();
            Address col = toAddr(mem.getInt(vt.subtract(4)) & 0xffffffffL);
            if (mem.getInt(col) != 0) return null;
            Address td = toAddr(mem.getInt(col.add(12)) & 0xffffffffL);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 200; i++) {
                byte c = mem.getByte(td.add(8 + i));
                if (c == 0) break;
                sb.append((char) c);
            }
            String n = sb.toString();
            return n.startsWith(".?AV") ? n.substring(4, n.length() - 2) : null;
        } catch (Exception e) {
            return null;
        }
    }

    // vftables stored by f or by functions it calls (depth 2): scalar operands whose RTTI resolves to a class
    void vftables(Function f, int depth, Set<Function> seen, LinkedHashMap<Address, String> found) {
        if (f == null || depth < 0 || !seen.add(f)) return;
        Listing lst = currentProgram.getListing();
        for (Instruction ins : lst.getInstructions(f.getBody(), true)) {
            for (int op = 0; op < ins.getNumOperands(); op++) {
                for (Object o : ins.getOpObjects(op)) {
                    if (o instanceof ghidra.program.model.scalar.Scalar) {
                        long v = ((ghidra.program.model.scalar.Scalar) o).getUnsignedValue();
                        Address a;
                        try { a = toAddr(v); } catch (Exception e) { continue; }
                        if (currentProgram.getMemory().contains(a)) {
                            String n = rttiName(a);
                            if (n != null) found.putIfAbsent(a, n);
                        }
                    }
                }
            }
            for (Reference r : ins.getReferencesFrom()) {
                if (r.getReferenceType().isCall()) vftables(getFunctionAt(r.getToAddress()), depth - 1, seen, found);
            }
        }
    }

    public void run() throws Exception {
        String[] a = getScriptArgs();
        File out = new File(a[0]);
        out.mkdirs();
        Address base = toAddr(Long.parseLong(a[1], 16));
        int rows = Integer.parseInt(a[2]);
        Memory mem = currentProgram.getMemory();
        di = new DecompInterface();
        di.openProgram(currentProgram);
        try (PrintWriter idx = new PrintWriter(new File(out, "types.tsv"))) {
            idx.println("row\ttype_byte\tsignature\tfactory\tclasses");
            for (int i = 0; i < rows; i++) {
                Address row = base.add(i * 20L);
                byte[] g = new byte[16];
                mem.getBytes(row, g);
                StringBuilder sig = new StringBuilder();
                for (byte x : g) sig.append(String.format("%02x", x & 0xff));
                long fp = mem.getInt(row.add(16)) & 0xffffffffL;
                Function fac = fp == 0 ? null : getFunctionAt(toAddr(fp));
                if (fac == null && fp != 0) fac = createFunction(toAddr(fp), null);
                LinkedHashMap<Address, String> vts = new LinkedHashMap<>();
                vftables(fac, 2, new HashSet<>(), vts);
                List<String> names = new ArrayList<>(vts.values());
                String tb = String.format("%02X", g[0] & 0xff);
                idx.println(i + "\t" + tb + "\t" + sig + "\t" + (fac == null ? "-" : fac.getEntryPoint()) + "\t" + String.join(",", names));
                if (fac == null) continue;
                File d = new File(out, tb + "_" + (names.isEmpty() ? "unknown" : names.get(0)));
                d.mkdirs();
                try (PrintWriter w = new PrintWriter(new File(d, "factory.c"))) { w.println(decomp(fac)); }
                for (Map.Entry<Address, String> vt : vts.entrySet()) {   // every virtual method of each class found
                    Address p = vt.getKey();
                    for (int k = 0; k < 64; k++) {
                        long t = mem.getInt(p.add(4L * k)) & 0xffffffffL;
                        Function m = getFunctionAt(toAddr(t));
                        if (m == null) {
                            if (k > 0 && rttiName(p.add(4L * k)) != null) break;   // next vftable starts
                            MemoryBlock blk = mem.getBlock(toAddr(t));
                            if (blk == null || !blk.isExecute()) break;
                            m = createFunction(toAddr(t), null);
                            if (m == null) break;
                        }
                        if (k > 0 && rttiName(p.add(4L * k)) != null) break;
                        String cls = vt.getValue();
                        try (PrintWriter w = new PrintWriter(new File(d, String.format("%s_v%02d_%s.c", cls, k, m.getName())))) {
                            w.println(decomp(m));
                        }
                    }
                }
            }
        }
        println("type table exported");
    }
}
