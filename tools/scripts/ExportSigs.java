// Headless: decompile every function referencing an ICQ DB entry signature, and every caller of time-zone APIs.
// Output: one C file per function in the directory given as the first script argument, plus index.tsv.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.mem.*;
import java.io.*;
import java.util.*;

public class ExportSigs extends GhidraScript {
    static final String STD = "23a3dbdfb8d1118a6500600871a391";
    static final String ALT = "3bc15c5c95d3118dd700104b06462e";
    static final String[] TIME_APIS = {"GetTimeZoneInformation", "_timezone", "_tzset", "localtime", "mktime",
        "gmtime", "time", "_ftime", "GetLocalTime", "GetSystemTime", "SystemTimeToFileTime", "FileTimeToLocalFileTime",
        "LocalFileTimeToFileTime", "FileTimeToSystemTime", "SystemTimeToTzSpecificLocalTime", "_mktime", "_localtime"};

    byte[] hex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return b;
    }

    Map<Function, String> todo = new LinkedHashMap<>();

    void addRefs(Address a, String why) {
        for (Reference r : getReferencesTo(a)) {
            Function f = getFunctionContaining(r.getFromAddress());
            if (f != null) todo.merge(f, why, (x, y) -> x.contains(y) ? x : x + "; " + y);
        }
    }

    public void run() throws Exception {
        File out = new File(getScriptArgs()[0]);
        out.mkdirs();
        Memory mem = currentProgram.getMemory();
        for (String[] s : new String[][]{{"std", STD}, {"alt", ALT}}) {
            byte[] pat = hex(s[1]);
            Address a = mem.findBytes(currentProgram.getMinAddress(), pat, null, true, monitor);
            while (a != null) {
                Address start = a.subtract(1);                   // the type byte precedes the 15-byte tail
                int type = mem.getByte(start) & 0xff;
                String why = String.format("sig %s %02X @ %s", s[0], type, start);
                addRefs(start, why);
                addRefs(a, why);
                a = mem.findBytes(a.add(1), pat, null, true, monitor);
            }
        }
        SymbolTable st = currentProgram.getSymbolTable();
        for (String api : TIME_APIS) {
            for (Symbol sym : st.getSymbols(api)) {
                addRefs(sym.getAddress(), "calls " + api);
                for (Reference r : getReferencesTo(sym.getAddress())) {      // thunks / IAT pointers
                    Function thunk = getFunctionContaining(r.getFromAddress());
                    if (thunk != null && thunk.isThunk()) addRefs(thunk.getEntryPoint(), "calls " + api);
                    addRefs(r.getFromAddress(), "calls " + api);
                }
            }
        }
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        try (PrintWriter idx = new PrintWriter(new File(out, "index.tsv"))) {
            idx.println("function\taddress\treason");
            for (Map.Entry<Function, String> e : todo.entrySet()) {
                Function f = e.getKey();
                DecompileResults res = di.decompileFunction(f, 120, monitor);
                String name = f.getName() + "_" + f.getEntryPoint();
                try (PrintWriter w = new PrintWriter(new File(out, name + ".c"))) {
                    w.println("// " + e.getValue());
                    w.println(res.decompileCompleted() ? res.getDecompiledFunction().getC() : "// decompile failed: " + res.getErrorMessage());
                }
                idx.println(f.getName() + "\t" + f.getEntryPoint() + "\t" + e.getValue());
            }
        }
        println("functions exported: " + todo.size());
    }
}
