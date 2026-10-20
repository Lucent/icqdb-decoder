// Headless: find instructions with a scalar operand equal to any given value; decompile containing functions.
// Args: output dir, then decimal values.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import java.io.*;
import java.util.*;

public class FindImm extends GhidraScript {
    public void run() throws Exception {
        String[] a = getScriptArgs();
        File out = new File(a[0]);
        out.mkdirs();
        Set<Long> want = new HashSet<>();
        for (int i = 1; i < a.length; i++) want.add(Long.parseLong(a[i]));
        Map<Function, Set<Long>> hits = new LinkedHashMap<>();
        for (Instruction ins : currentProgram.getListing().getInstructions(true)) {
            for (int op = 0; op < ins.getNumOperands(); op++) {
                for (Object o : ins.getOpObjects(op)) {
                    if (o instanceof Scalar && want.contains(((Scalar) o).getUnsignedValue())) {
                        Function f = getFunctionContaining(ins.getAddress());
                        if (f != null) hits.computeIfAbsent(f, k -> new TreeSet<>()).add(((Scalar) o).getUnsignedValue());
                    }
                }
            }
        }
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        try (PrintWriter idx = new PrintWriter(new File(out, "index.tsv"))) {
            for (Map.Entry<Function, Set<Long>> e : hits.entrySet()) {
                Function f = e.getKey();
                DecompileResults r = di.decompileFunction(f, 120, monitor);
                try (PrintWriter w = new PrintWriter(new File(out, f.getName() + ".c"))) {
                    w.println("// constants " + e.getValue());
                    w.println(r.decompileCompleted() ? r.getDecompiledFunction().getC() : "// decompile failed");
                }
                idx.println(f.getName() + "\t" + e.getValue());
            }
        }
        println("functions: " + hits.size());
    }
}
