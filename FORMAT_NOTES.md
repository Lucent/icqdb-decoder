# ICQ 99a–2003a database: notes beyond the Miranda spec

The reference is Miranda's `import-ICQ_Db_Specs.txt` (Derek Soeder's ICQNEWDB.TXT, maintained by Strickz). These notes record what we found by decoding real ICQ 2000b (IDX version 18) and ICQ 2001b (version 19) databases. Each finding was checked against every entry of that kind in those files.

## Timestamps are not UTC

ICQ stores `mktime(gmtime(time()))` (`BCTime::ResetTime` in `icqmutl.dll`, ICQ 2000b). `gmtime` breaks true UTC into fields with `tm_isdst = 0`, and `mktime` then reads those fields back as local standard time. The stored value is therefore **true UTC + `_timezone`**: the logging PC's standard offset in seconds west of UTC, for example +18000 for US Eastern.

- The offset is the same all year; daylight saving time plays no part.
- ICQ's own display reverses it: `localtime(stored - _timezone)` (`BCTime::GetFullTime`).
- Exporters that treat the stored value as UTC, such as ICQExport and Miranda before its fix, show every time offset by the PC's time zone.
- `icqdb` keeps the raw value and gives true UTC when the offset is supplied with `--tz-west-hours`.

## Entry types (ICQCore.dll factory table, ICQ 2000b)

ICQCore keeps a table of 23 rows. Each row is a 16-byte signature followed by a pointer to a factory function. The class names come from MSVC RTTI on the vftable that each factory's constructor installs.

| Type | Class | Meaning |
|---|---|---|
| E0 | BCMsgEvent | message (subtypes: message, URL, authorization, you-were-added, contacts, …) |
| E1 | BCChatMsgEvent | chat request |
| E2 | BCFileMsgEvent | file request |
| E3 | BCExternalMsgEvent | external application event |
| E4 | BCOwnerUserInfo | owner's details (My Details) |
| E5 | BCUserInfo | contact |
| E6 | BCSchedulerMsgEvent | reminder |
| E7 | BCGroupSeperator | contact-list group separator (Miranda's importer guessed "address book") |
| EA | MCOnlinePluginEvent | plugin event (online) |
| EB | MCOfflinePluginEvent | plugin event (offline) |
| ED | CChatArchiveData | saved chat session |
| C1 (`c16dc32b…` signature) | active-list user | ICQ Active Lists |
| A0 (`a0c00c2f…`) | BCOnlineMsgEvent | URL / online message |
| 50 (`503bc15c…`) | BCRealMsgEvent | long message |
| E8, E9, EC, EE, EF, F1, F6, F7, 81 (`81852330…`) | — | in the table but with no factory in ICQCore; created elsewhere. Miranda calls EE a note, EF an event folder, F1 the server list; E9 sits at IDX entry 1007 (sound themes) |

Classes serialize through `BCSerializedObject::Serialize(BCStream*, mode)`, where mode `0x57524954` ('WRIT') writes and anything else reads (`icqmutl.dll`).

## Folder headers (IDX ids 0–15, no signature)

Entry N (0–15) is the header for filing category N, the "filed" LONG at +4 of every entry. The 16 bytes at +0x0C are zero, and the body is:

- LONG category (= N)
- LONG n
- LONG entry count
- n LONG IDX offsets, the roots of that category's own index tree (-1 = empty)

The counts match the entries decoded: 58 contacts (category 1), 113 system messages (9), 8 plugin records (10), 2 chat archives (11). Unread messages (category 5) are not counted and have no tree.

## Event folders / message archive (EF, IDX ids 1014, 1015, 1025)

Each record is a tree of `BCArchiveListObject` nodes. The entry separator is the root node's version. A node is serialized children-first:

- [WORD version] (absent for the root, whose version is the entry separator)
- LONG child count, then the children (recursively)
- LONG folder id
- LONG (unknown)
- LONG kind bits: 0x1000 received, 0x2000 sent, 0x4000 sent & received, 0x10000 system, 0x40000 message dialog, 0x400000 from web, 0x200000 root
- WORD + name
- LONG flags
- LONG UIN (contact nodes)
- LONG count

The read path calls stream slot 0x78 between UIN and count, but it consumes no bytes. Parses of real 2000b and 2001b databases end exactly at the entry length.

- 1014 = "Chats" and 1015 = "Messages": single root folder nodes.
- 1025 = the message archive. Under the root "Messages" sit the six built-in folders (Message Dialog, Received, Sent Items, Sent & Received, System, From Web), each with one child node per contact (name = nickname, uin = UIN, count = messages). Folder counts match the data: Received + Sent = Sent & Received, and System = the number of system messages. This is the only place that gives a nickname for contacts without a contact record.

## Signatures that differ beyond the type byte

- `A0 C00C2F5C95D3118DD700104B06462E`: URL / online message (BCOnlineMsgEvent), short-message layout. In one ICQ 2000b database it held 10 URLs and 3 contact lists. ICQExport and most scanners look only for the `23A3DBDF…` and `3BC15C5C…` tails, so they miss these.
- `50 3BC15C5C95D3118DD700104B06462E`: long message.
- `81 852330B345D311AF240090270D8E07`: in the factory table without a factory. Seen at IDX id 1009 (the spec's "222 bytes of binary data"); not decoded yet.

## Walking the database

- The IDX is a search tree rooted at the IDX offset stored at IDX+12. An index node is (lowest id, highest id, lower, this, higher), where pointers ≥ 0xF0000000 mean none. A data leaf has status -2, then id, next, prev and DAT offset. Live entries are the leaves reachable from the root.
- **Stale slots:** freed entries keep a status -2 slot with their old id and DAT offset. In one ICQ 2000b database, 78,262 of 89,339 status -2 slots were stale (about 13,800 ids used, 11,044 live). Their DAT space has been reused, so a stale slot points into the middle of other data. Sometimes it lands exactly on a newer entry, which is why some entries appear to have several slots.
- **Unread messages** (entry "filed" value 5, also 7) are **not in the tree**. They are reachable only through slots outside it, and a tree-only reader misses them. Recover a stale-slot target when its DAT entry is intact and carries the same id.
- A few tree leaves point at non-entries (corruption). Report them instead of decoding them.
- The LONG at +0 of a DAT entry is the entry length, excluding itself. It is reliable. Every byte between the decoded fields and `+4+length` should be accounted for.

## Messages (signature `E0 23A3DBDF…`, long variant `50 3BC15C5C…`, URL variant `A0 3BC15C5C…`)

The layout up to the timestamp matches the spec. After the timestamp, the spec says "27 zeroes" for short messages and "19 zeroes" for long ones. In practice:

| Offset after timestamp | Size | Short | Long |
|---|---|---|---|
| +0 | 13 | zero | zero |
| +13 | 4 | `FF FF FF FF` (always) | `FF FF FF FF` (always) |
| +17 | 2 | zero | zero |
| +19 | 4 | — | **text colour** (Windows COLORREF `0x00BBGGRR`) |
| +23 | 4 | — | **background colour** (COLORREF) |
| +27 | … | — | ICQ 2001b+: WORD+rich text (RTF), WORD+UTF-8 text; the two trailing LONGs from the spec are optional |

- The colours vary per message and per contact; senders chose their own. They are not documented in the spec, and ICQExport drops them.
- Many entries end with 8 or 16 bytes of **slack**: leftover buffer bytes from earlier records, at the very end of the entry. They are not fields.
- In ICQ 2001b databases, the rich-text and UTF-8 fields are present even when both are empty (two zero WORDs).
- The entry separator WORD shows which ICQ build wrote the entry. One database can mix builds; for example, an ICQ 2000b database contains entries with separators `0x1CC`, `0x1CF` and `0x1D1`. Rich text appears only with 2001b-era separators (`0x203`+); 2001a entries (`0x1D1`) have only the colours.
- Values seen in the filed / "entry type" LONG at +4: 0 (message), 5 (unread), 7, 9 (system).
- Subtypes seen besides 1 (message) and 4 (URL): 6, 7, 8, 9, 12, 13, 14, 19. These match the ICQ protocol's event types: authorization request, denied and granted, server message, you-were-added, web pager, e-mail express, contacts.
- Contact-status values seen: 0, 1, 4, 14, -1. The value 1 is not in the spec.

## File requests (`E2 23A3DBDF…`) and chat requests (`E1 23A3DBDF…`)

These are not described in the spec. They use the message layout through the same 19-byte block after the timestamp. A file request then continues with:

- WORD + file name
- LONG file size in bytes
- WORD + local path the file was saved to (empty for files you sent)
- slack

The chat request's participant list is not decoded yet. Its bytes are kept, and its length-prefixed strings are listed.

## Contacts (`E5`) and My Details (`E4`)

- The ICQ 2000a/b layout (WAV list, then property blocks) and the 2001a/b layout (no WAV list) match the spec. The 2002a layout adds an extra LONG and separator.
- My Details holds the ICQ password and POP3 account. `icqdb` redacts them unless `--include-secrets` is given.

## Not yet decoded

Record bodies for E7 (group separator), E9, EC, ED (chat archive), EF, plus the entries with no signature (IDX numbers 0–14 and 1005–1110 from the spec's IDX table) are not decoded field by field yet. Their raw bytes are kept, and their length-prefixed strings are listed. The next step is the classes' `Serialize` methods.

## Differences from ICQExport (github.com/patric-r/ICQExport)

Compared message by message on one 10,877-message ICQ 2000b database: 10,710 identical. The rest:

1. **Messages to one contact in the same second collapse into one.** Its `TreeMultimap` compares messages by timestamp only. 165 messages were in such groups, and 84 were lost.
2. **Text is decoded as ISO-8859-1** instead of Windows-1252, so 0x80–0x9F (curly quotes, dashes, €) become control characters.
3. Messages containing a NUL byte are skipped.
4. Colours, unread state, contact status, subtypes (authorization, you-were-added, and so on), file requests, chat requests, rich text and UTF-8 text are not exported. Subtype entries are printed as ordinary messages.
5. Stored values are treated as UTC and printed in the JVM's zone. Since the stored value is UTC + the logging PC's standard offset, every time is off by that offset (+5 h for US Eastern).
6. A contact's whole property block is lost when one property has an unsupported type (`6D 6E` sublist, type 111).
