# -*- coding: utf-8 -*-
# @category Analysis
import os
import re
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
from ghidra.program.model.symbol import RefType

program = getCurrentProgram()
listing = program.getListing()
ref_mgr = program.getReferenceManager()
func_mgr = program.getFunctionManager()
mem = program.getMemory()
base_addr = program.getImageBase().getOffset()

decomp = DecompInterface()
decomp.openProgram(program)
monitor = ConsoleTaskMonitor()

prog_tag = program.getName().replace(".elf", "")
out_dir = os.path.join("output", prog_tag)
if not os.path.exists(out_dir):
    os.makedirs(out_dir)

report_lines = []
decompiled_lines = []
decompiled_seen = set()
found_offsets = {}
dvar_register_funcs = set()
all_dvar_candidates = {}  # name -> info

def log(msg):
    print(msg)
    report_lines.append(msg)

def rel_of(addr_obj):
    return addr_obj.getOffset() - base_addr

def dump_decompiled(func, label):
    if func is None:
        return
    entry = func.getEntryPoint().getOffset()
    if entry in decompiled_seen:
        return
    decompiled_seen.add(entry)
    res = decomp.decompileFunction(func, 90, monitor)
    if res and res.decompileCompleted():
        c_code = res.getDecompiledFunction().getC()
        decompiled_lines.append("// ==========================================")
        decompiled_lines.append("// {} | Func: {} | Entry: 0x{:X} | RelOffset: 0x{:X}".format(
            label, func.getName(), entry, entry - base_addr
        ))
        decompiled_lines.append("// ==========================================")
        decompiled_lines.append(c_code)
        decompiled_lines.append("")

def dump_call_neighborhood(func, label, caller_depth=2, callee_depth=1):
    if func is None:
        return
    dump_decompiled(func, label)

    if caller_depth > 0:
        for ref in ref_mgr.getReferencesTo(func.getEntryPoint()):
            caller = getFunctionContaining(ref.getFromAddress())
            if caller is not None and caller != func:
                dump_call_neighborhood(caller, label + "_CALLER", caller_depth - 1, 0)

    if callee_depth > 0:
        inst_iter = listing.getInstructions(func.getBody(), True)
        while inst_iter.hasNext():
            inst = inst_iter.next()
            if inst.getFlowType().isCall():
                for ref in inst.getReferencesFrom():
                    callee = func_mgr.getFunctionAt(ref.getToAddress())
                    if callee is not None and callee != func:
                        dump_decompiled(callee, label + "_CALLEE")

def find_pointer_xrefs_in_data(target_offset):
    """Findet Pointer auf einen String in .rodata/.data, falls Code nicht direkt referenziert."""
    hits = []
    for block in mem.getBlocks():
        if not block.isInitialized() or block.isExecute():
            continue
        start = block.getStart()
        end = block.getEnd()
        cur = start
        while cur is not None and cur.compareTo(end) <= 0:
            try:
                val = mem.getLong(cur)
                if val == target_offset:
                    hits.append(cur)
                cur = cur.add(8)
            except:
                break
    return hits

log("=== START AIO FULL AUTO-RE: {} ===".format(program.getName()))
log("Image Base: 0x{:X}\n".format(base_addr))

# 1. Gezielte Anker-Strings für PreGame, ServerCommands, Client-Namen & Render-Dvars
anchor_patterns = [
    # ServerCommands & Console Execution
    ("setclientdvar", "GSC_SetClientDvar"),
    ("setclientdvars", "GSC_SetClientDvars"),
    ("EXE_SERVERCOMMANDOVERFLOW", "SV_GameSendServerCommand_Overflow"),
    ("v %s", "SetClientDvar_CmdFormat"),
    ("Cbuf_AddText", "Cbuf_AddText_Ref"),
    ("Cmd_ExecuteSingleCommand", "Cmd_Exec_Ref"),
    ("SV_SendServerCommand", "SV_SendServerCommand_Str"),

    # Lobby / PreGame / Client-Namen / Host-Kontrolle
    ("party_maxplayers", "Party_Lobby_Config"),
    ("party_hostname", "Party_Hostname"),
    ("party_connectToOthers", "Party_Connect"),
    ("clanName", "ClanTag_Stats"),
    ("live_service", "Live_Service"),
    ("sv_hostname", "SV_Hostname"),
    ("g_gametype", "Game_Gametype"),
    ("ui_gametype", "UI_Gametype"),
    ("xblive_privatematch", "PrivateMatch_Flag"),
    ("systemlink", "SystemLink_Flag"),

    # Sicht / Rendering / Wallhack- & Engine-Dvars
    ("r_znear", "Dvar_Anchor_r_znear"),
    ("r_fog", "Dvar_Anchor_r_fog"),
    ("r_fullbright", "Dvar_Anchor_r_fullbright"),
    ("r_dof_enable", "Dvar_Anchor_r_dof"),
    ("r_lodBiasRigid", "Dvar_Anchor_r_lodBiasRigid"),
    ("r_lodBiasSkinned", "Dvar_Anchor_r_lodBiasSkinned"),
    ("r_drawSun", "Dvar_Anchor_r_drawSun"),
    ("r_drawWater", "Dvar_Anchor_r_drawWater"),
    ("r_specularMap", "Dvar_Anchor_r_specularMap"),
    ("cg_fov", "Dvar_Anchor_cg_fov"),
    ("cg_fovScale", "Dvar_Anchor_cg_fovScale"),
    ("cg_thirdPerson", "Dvar_Anchor_cg_thirdPerson"),
    ("cg_drawThroughWalls", "Dvar_Anchor_cg_drawThroughWalls"),
    ("cg_enemyNameFadeIn", "Dvar_Anchor_cg_enemyNameFadeIn"),
    ("cg_enemyNameFadeOut", "Dvar_Anchor_cg_enemyNameFadeOut"),
    ("g_speed", "Dvar_Anchor_g_speed"),
    ("g_gravity", "Dvar_Anchor_g_gravity"),
    ("jump_height", "Dvar_Anchor_jump_height"),
    ("bg_fallDamageMinHeight", "Dvar_Anchor_fallDamage"),
    ("player_sustainAmmo", "Dvar_Anchor_sustainAmmo"),
]

# Regex für kompletten Dvar-Sweep über alle Strings im Binary
dvar_regex = re.compile(
    r"^(cg_|r_|g_|sv_|cl_|bg_|fx_|ui_|party_|scr_|player_|jump_|perk_|veh_|ai_|snd_|com_|net_|phys_|ragdoll_|waypoint_|compass)[A-Za-z0-9_]{2,56}$"
)

data_iter = listing.getDefinedData(True)
while data_iter.hasNext():
    data = data_iter.next()
    if not data.hasStringValue():
        continue
    raw_val = str(data.getValue())
    val = raw_val.strip('"')
    if len(val) < 2:
        continue

    addr = data.getAddress()
    str_offset = addr.getOffset()

    # A) Kompletten Dvar-Katalog einsammeln
    if dvar_regex.match(val):
        refs = list(ref_mgr.getReferencesTo(addr))
        ref_funcs = []
        for r in refs:
            f = getFunctionContaining(r.getFromAddress())
            if f is not None:
                ref_funcs.append("0x{:X}".format(rel_of(f.getEntryPoint())))
        all_dvar_candidates[val] = {
            "str_addr": str_offset - base_addr,
            "xref_count": len(refs),
            "funcs": sorted(set(ref_funcs))
        }

    # B) Anker-Patterns prüfen
    val_low = val.lower()
    for pat, label in anchor_patterns:
        pat_low = pat.lower()
        if pat_low == val_low or (len(pat_low) >= 6 and pat_low in val_low):
            refs = list(ref_mgr.getReferencesTo(addr))
            log("[ANCHOR] '{}' (matched '{}') @ Rel 0x{:X} | Direct XREFs: {}".format(
                val[:80], pat, str_offset - base_addr, len(refs)
            ))

            # Fallback: Pointer-Tabellen in .rodata/.data durchsuchen, falls 0 Code-XREFs
            if len(refs) == 0:
                ptr_hits = find_pointer_xrefs_in_data(str_offset)
                for p_addr in ptr_hits:
                    log("  -> [DATA-PTR] @ Rel 0x{:X}".format(p_addr.getOffset() - base_addr))
                    for pref in ref_mgr.getReferencesTo(p_addr):
                        pfunc = getFunctionContaining(pref.getFromAddress())
                        if pfunc is not None:
                            log("     -> Code XREF via Table in {} @ Rel 0x{:X}".format(
                                pfunc.getName(), rel_of(pfunc.getEntryPoint())
                            ))
                            dump_call_neighborhood(pfunc, label + "_TBL", caller_depth=2, callee_depth=1)

            for ref in refs:
                from_addr = ref.getFromAddress()
                func = getFunctionContaining(from_addr)
                if func is None:
                    continue
                f_rel = rel_of(func.getEntryPoint())
                log("  -> XREF 0x{:X} in {} (Rel: 0x{:X})".format(
                    from_addr.getOffset() - base_addr, func.getName(), f_rel
                ))

                # Call-Neighborhood dumpen (Caller & Callees ohne Parameter-Gate!)
                dump_call_neighborhood(func, "{} ({})".format(label, pat), caller_depth=2, callee_depth=1)

                # Spezifische Offsets für C++ Header vormerken
                if pat == "EXE_SERVERCOMMANDOVERFLOW":
                    found_offsets["SV_GAMESENDSERVERCOMMAND_OVERFLOW_INNER"] = f_rel
                    # Direkte Caller von 0x3AA330 sind meist SV_SendServerCommand / SV_GameSendServerCommand!
                    for cref in ref_mgr.getReferencesTo(func.getEntryPoint()):
                        cfunc = getFunctionContaining(cref.getFromAddress())
                        if cfunc is not None:
                            c_rel = rel_of(cfunc.getEntryPoint())
                            found_offsets["SV_SENDSERVERCOMMAND_CALLER_{:X}".format(c_rel)] = c_rel

                elif pat in ("setclientdvar", "setclientdvars"):
                    found_offsets["GSC_{}".format(pat.upper())] = f_rel

                elif pat == "Cbuf_AddText":
                    found_offsets["CBUF_ADDTEXT_REF"] = f_rel

                elif pat == "party_maxplayers" and val_low == "party_maxplayers":
                    found_offsets["PARTY_LOBBY_INIT"] = f_rel

                elif pat == "clanName":
                    found_offsets["LIVESTATS_CLANTAG_{:X}".format(f_rel)] = f_rel

                elif label.startswith("Dvar_Anchor_"):
                    found_offsets["INIT_{}".format(pat.upper())] = f_rel
                    # Alle aufgerufenen Funktionen in Dvar-Init-Routinen als Dvar_Register_* erfassen
                    inst_iter = listing.getInstructions(func.getBody(), True)
                    while inst_iter.hasNext():
                        inst = inst_iter.next()
                        if inst.getFlowType().isCall():
                            for r in inst.getReferencesFrom():
                                sub = func_mgr.getFunctionAt(r.getToAddress())
                                if sub is not None:
                                    dvar_register_funcs.add(sub)
                                    found_offsets["DVAR_REG_CANDIDATE_{:X}".format(rel_of(sub.getEntryPoint()))] = rel_of(sub.getEntryPoint())

# 2. Aus allen erkannten Dvar_Register-Funktionen sämtliche registrierten Dvars rückwärts auflösen
for reg_func in dvar_register_funcs:
    reg_addr = reg_func.getEntryPoint()
    for ref in ref_mgr.getReferencesTo(reg_addr):
        call_addr = ref.getFromAddress()
        inst = listing.getInstructionAt(call_addr)
        # 30 Instruktionen rückwärts statt 12 (wichtig bei x86-64 Instruction Scheduling)
        for _ in range(30):
            if inst is None:
                break
            inst = inst.getPrevious()
            if inst is None:
                break
            for op_ref in inst.getReferencesFrom():
                d = listing.getDefinedDataAt(op_ref.getToAddress())
                if d is not None and d.hasStringValue():
                    s = str(d.getValue()).strip('"')
                    if 2 <= len(s) <= 64 and " " not in s and "/" not in s:
                        if s not in all_dvar_candidates:
                            all_dvar_candidates[s] = {
                                "str_addr": op_ref.getToAddress().getOffset() - base_addr,
                                "xref_count": 1,
                                "funcs": ["0x{:X}".format(rel_of(reg_func.getEntryPoint()))]
                            }

# 3. C++ Header für OpenOrbis PRX schreiben
header_lines = [
    "#pragma once",
    "#include <stdint.h>",
    "",
    "// Auto-generated by Ghidra Headless AIO-RE for " + program.getName(),
    "// Image Base in ELF: 0x{:X}".format(base_addr),
    "// Hinweis: Offsets sind relativ zur Image-Base (ASLR-Slide im PRX addieren!)",
    ""
]

for name, rel_off in sorted(found_offsets.items()):
    clean_name = re.sub(r"[^A-Za-z0-9_]", "_", name.upper())
    header_lines.append("constexpr uintptr_t OFFSET_{} = 0x{:X};".format(clean_name, rel_off))

# 4. Dvar-Dump mit String-Offset & Referenzen schreiben
dvar_lines = [
    "# BO2 PS4 Dvar Dump ({}) - Total: {}".format(prog_tag, len(all_dvar_candidates)),
    "# Format: DVAR_NAME | STR_REL_OFFSET | XREFS | REFERENCING_FUNCS",
    ""
]
for dname in sorted(all_dvar_candidates.keys(), key=lambda x: x.lower()):
    info = all_dvar_candidates[dname]
    dvar_lines.append("{} | 0x{:X} | xrefs={} | funcs={}".format(
        dname, info["str_addr"], info["xref_count"], ",".join(info["funcs"])
    ))

with open(os.path.join(out_dir, "offsets_report.txt"), "w") as f:
    f.write("\n".join(report_lines))

with open(os.path.join(out_dir, "offsets.h"), "w") as f:
    f.write("\n".join(header_lines))

with open(os.path.join(out_dir, "decompiled_functions.c"), "w") as f:
    f.write("\n".join(decompiled_lines))

with open(os.path.join(out_dir, "dvars_dump.txt"), "w") as f:
    f.write("\n".join(dvar_lines))

log("\n=== DONE [{}]! Offsets: {} | Decompiled Funcs: {} | Dvars: {} ===".format(
    prog_tag, len(found_offsets), len(decompiled_seen), len(all_dvar_candidates)
))
