# icqdb decoder

A lossless decoder for ICQ 99a–2003a message databases (`*.idx` + `*.dat`), the format the classic ICQ clients
(99a, 2000a/b, 2001a/b, 2002a, 2003a) kept your message history in. Plain Python 3, no dependencies.

```
python3 icqdb.py "C:/Program Files/ICQ/2000b/12345678" -o 12345678.jsonl --tz-west-hours 5
python3 icqdb_text.py 12345678.jsonl transcripts/ --zone America/New_York
```

`icqdb.py` writes one JSON object per database entry: messages, long messages, URLs, file requests, chat requests,
contacts, the owner's details, folders and plugin records. `icqdb_text.py` turns that into one readable transcript
per contact.

- **Nothing is dropped.** Every byte of every entry is decoded into a named field or kept as hex under `undecoded`
  (`slack` for buffer leftovers).
- **It walks the index** instead of scanning for signatures, so stale copies are not mistaken for messages. Unread
  messages, which sit outside the index tree, are recovered from their slots.
- **True UTC times.** ICQ stored `mktime(gmtime(now))`: true UTC plus the PC's standard (non-DST) offset. Pass the
  PC's offset west of UTC in hours (`--tz-west-hours 5` for US Eastern) to get `time_utc`; the raw value is always
  kept. Exporters that read the stored value as UTC are off by the PC's time zone.
- **Text is Windows-1252**, with ICQ 2001b's RTF and UTF-8 copies decoded when present; raw bytes are kept whenever
  they cannot round-trip. Long messages keep their text and background colours.
- **Secrets are redacted.** The owner's ICQ password and POP3 account are written only with `--include-secrets`.

`FORMAT_NOTES.md` documents what this decoder found beyond the Miranda specification (entry types from ICQCore's
factory table, folder headers, the message archive tree, the time rule, colours, file requests, stale slots) and
how its output differs from ICQExport.

## How the formats were worked out

`tools/scripts/` holds the Ghidra (12.x) headless scripts used to read ICQ 2000b's own code: export signature
tables, find where a signature is used, dump vtables, resolve MSVC RTTI class names, decompile by address or name.
Run them with `analyzeHeadless <project> <name> -process <dll> -postScript <Script>.java <args>` against your own
copy of the ICQ program files; none are included here.

## Status

Decoded: everything in real ICQ 2000b and 2001b databases except sound-theme records (E9) and type-81 records,
which are kept as raw bytes, and chat-request participant lists.

## License

MIT. ICQ is a trademark of its owners; this project is not affiliated with them.
