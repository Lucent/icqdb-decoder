// Headless: print the vftable of each class whose name matches (arg 1), as slot offset -> function name.
// Uses exported/demangled vftable symbols (e.g. BCStream::vftable).
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;

public class DumpVtable extends GhidraScript {
    public void run() throws Exception {
        String want = getScriptArgs()[0];
        Memory mem = currentProgram.getMemory();
        for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(true)) {
            if (!s.getName().contains("vftable") || !s.getParentNamespace().getName().contains(want)) continue;
            println("== " + s.getName(true) + " @ " + s.getAddress());
            for (int k = 0; k < 80; k++) {
                long t = mem.getInt(s.getAddress().add(4L * k)) & 0xffffffffL;
                Address ta;
                try { ta = toAddr(t); } catch (Exception e) { break; }
                MemoryBlock b = mem.getBlock(ta);
                if (b == null || !b.isExecute()) break;
                Function f = getFunctionAt(ta);
                Symbol sym = getSymbolAt(ta);
                println(String.format("  +0x%02x  %s", 4 * k, f != null ? f.getName(true) : sym != null ? sym.getName(true) : ta.toString()));
            }
        }
    }
}
