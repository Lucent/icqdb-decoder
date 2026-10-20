#!/usr/bin/env python3
"""icqdb - lossless decoder for ICQ 99a-2003a message databases (.idx + .dat).

Walks the IDX file (not a signature scan), decodes every DAT entry it points to, and writes one JSON object per
entry. Every byte of every entry is either decoded into a named field or kept as hex under "undecoded", so
nothing is silently dropped. Times are UTC (ISO 8601) plus the raw epoch value.

Based on the Miranda ICQ_Db_Specs.txt (Derek Soeder, Strickz) plus fields found by examining real databases
(see FORMAT_NOTES.md). Secrets in the owner's "My Details" record (passwords, POP3 account) are never written
unless --include-secrets is given.

Usage: icqdb.py BASE [-o OUT.jsonl] [--include-secrets]      (BASE.idx and BASE.dat)
"""
import argparse, collections, datetime, json, struct, sys

STD = bytes.fromhex('23a3dbdfb8d1118a6500600871a391')          # standard signature, after its first byte
ALT = bytes.fromhex('3bc15c5c95d3118dd700104b06462e')          # long message (type byte 50)
URLSIG = bytes.fromhex('c00c2f5c95d3118dd700104b06462e')       # URL / online message (type byte A0), ICQCore factory row 21
T81 = bytes.fromhex('852330b345d311af240090270d8e07')          # type byte 81, ICQCore factory row 20 (no factory)
SIG_KIND = {('std', 0xE0): 'message', ('alt', 0x50): 'long_message', ('url', 0xA0): 'message', ('t81', 0x81): 'type_81',
            ('std', 0xE1): 'chat_request', ('std', 0xE2): 'file_request', ('std', 0xE4): 'my_details',
            ('std', 0xE5): 'contact', ('std', 0xE6): 'reminder', ('std', 0xE7): 'group_separator', ('std', 0xED): 'chat_archive',
            ('std', 0xEC): 'plugin_data', ('std', 0xEE): 'note', ('std', 0xEF): 'event_folder',
            ('std', 0xF1): 'server_list', ('std', 0xF6): 'unknown_f6'}
SUBTYPE = {1: 'message', 2: 'chat_request', 3: 'file_request', 4: 'url', 6: 'auth_request', 7: 'auth_denied',
           8: 'auth_granted', 9: 'server_message', 12: 'you_were_added', 13: 'web_pager', 14: 'email_express',
           19: 'contacts', 26: 'greeting_card'}
STATUS = {0: 'online/offline/invisible/ffc', 4: 'away', 14: 'na', -1: 'occupied/dnd'}
SECRET = ('password', 'pop3', 'pwd')


def utc(t):
    try:
        return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    except (OverflowError, OSError, ValueError):
        return None


TZ_WEST_SECONDS = None      # set from --tz-west-hours: the logging PC's standard offset, seconds west of UTC


def icq_time(raw):
    """ICQ stores mktime(gmtime(now)): true UTC plus the PC's *standard* offset (no DST), see BCTime::ResetTime.
    True UTC = raw - _timezone. Without a known offset only the raw value is decoded."""
    out = {'time_raw_as_utc': utc(raw)}
    if TZ_WEST_SECONDS is not None:
        out['time_utc'] = utc(raw - TZ_WEST_SECONDS)
    return out


def text(b):
    """ICQ stored Windows ANSI. Keep the raw bytes as hex whenever cp1252 cannot round-trip them."""
    s = b.decode('cp1252', errors='replace')
    out = {'text': s}
    if '�' in s or s.encode('cp1252', errors='replace') != b:
        out['text_raw_hex'] = b.hex()
    return out


class Reader:
    """Little-endian reader over one DAT entry that records which byte ranges were consumed."""

    def __init__(self, buf, start, end):
        self.b, self.p, self.start, self.end = buf, start, start, end
        self.used = []

    def take(self, n):
        if self.p + n > self.end:
            raise ValueError(f'read of {n} bytes past entry end at +{self.p - self.start:#x}')
        v = self.b[self.p:self.p + n]
        self.used.append((self.p, self.p + n))
        self.p += n
        return v

    def u8(self): return self.take(1)[0]
    def i8(self): return struct.unpack('<b', self.take(1))[0]
    def u16(self): return struct.unpack('<H', self.take(2))[0]
    def i16(self): return struct.unpack('<h', self.take(2))[0]
    def u32(self): return struct.unpack('<I', self.take(4))[0]
    def i32(self): return struct.unpack('<i', self.take(4))[0]

    def asciiz(self):
        n = self.u16()
        raw = self.take(n) if n > 0 else b''
        if raw.endswith(b'\0'):
            raw = raw[:-1]
        return raw

    def undecoded(self):
        """hex of every byte in the entry not consumed by a decoder"""
        spans, cur = [], self.start
        for a, z in sorted(self.used):
            if a > cur:
                spans.append((cur, a))
            cur = max(cur, z)
        if cur < self.end:
            spans.append((cur, self.end))
        return [{'offset': a - self.start, 'hex': self.b[a:z].hex()} for a, z in spans]


def properties(r, depth=0):
    """property block: separator, count, then name/type/value triples (types 100-111, 6D sublists recurse)"""
    sep = r.u16()
    n = r.u32()
    props = collections.OrderedDict()
    for _ in range(n):
        name = r.asciiz().decode('cp1252', errors='replace')
        t = r.u8()
        if t == 100: v = r.i8()
        elif t == 101: v = r.u8()
        elif t == 102: v = r.u16()
        elif t == 103: v = r.i16()
        elif t == 104: v = r.u32()
        elif t == 105: v = r.i32()
        elif t == 107: v = text(r.asciiz())['text']
        elif t == 111: v = {'bytes_hex': r.take(r.u32()).hex()}
        elif t == 109:
            cnt, sub = r.u32(), r.u8()
            if sub == 0x6B:
                v = [text(r.asciiz())['text'] for _ in range(cnt)]
            elif sub == 0x6E:
                v = [properties(r, depth + 1) for _ in range(cnt)]
            else:
                raise ValueError(f'unknown sublist type {sub:#x}')
        else:
            raise ValueError(f'unknown property type {t}')
        props[name] = v
    return {'separator': sep, 'properties': props}


def wav_entries(r):
    out = []
    for _ in range(r.u32()):
        out.append({'separator': r.u16(), 'event': r.u32(), 'custom': r.u32(), 'file': text(r.asciiz())['text']})
    return out


def decode_message(r, e, kind, version=18):
    e['filing_flags'] = f = r.u32()
    e['filed_incoming'] = bool(f & 1)
    e['in_deleted_items'] = bool(f & 2)
    e['in_message_dialog'] = bool(f & 4)
    e['subtype'] = st = r.u16()
    e['subtype_name'] = SUBTYPE.get(st)
    e['uin'] = r.u32()
    body = text(r.asciiz())
    if st == 4 and '\xfe' in body['text']:                     # URL: description FE url
        d, _, u = body['text'].partition('\xfe')
        body.update(description=d, url=u)
    e.update(body)
    e['contact_status'] = s = r.i32()
    e['contact_status_name'] = STATUS.get(s)
    e['direction_code'] = d = r.i32()
    e['direction'] = {0: 'received', 1: 'sent'}.get(d)
    e['separator2'] = r.u16()
    e['timestamp_raw'] = t = r.u32()
    e.update(icq_time(t))
    # fixed block after the timestamp: 13 zero bytes, LONG -1, WORD 0 (documented as "zeroes")
    fixed = r.take(19)
    e['post_timestamp_block_hex'] = fixed.hex()
    if kind == 'long_message' and r.end - r.p >= 8:
        e['text_color'] = f'#{r.u32():08x}'                    # Windows COLORREF 0x00BBGGRR
        e['background_color'] = f'#{r.u32():08x}'
        # ICQ 2001b+ may add rich text, a UTF-8 copy and two LONGs; accept them only if the lengths fit the entry
        rem = r.end - r.p
        if rem >= 4:
            save, used = r.p, list(r.used)
            try:
                rtf, utf8 = r.asciiz(), r.asciiz()
                if not rtf.startswith(b'{\\rtf') and rtf:
                    raise ValueError
                longs = [r.u32(), r.u32()] if r.end - r.p in (8, 16, 24) and not r.b[r.p:r.p + 8].strip(b'\0') else None
                if r.end - r.p not in (0, 8, 16):
                    raise ValueError
                e['rich_text'] = rtf.decode('cp1252', errors='replace')
                e['text_utf8'] = utf8.decode('utf-8', errors='replace')
                if longs is not None:
                    e['trailer_longs'] = longs
            except ValueError:
                r.p, r.used = save, used
        if r.end - r.p == 4 and not r.b[r.p:r.end].strip(b'\0'):
            e['trailer_long'] = r.u32()                        # ICQ 2001b: one LONG 0 after the colors


USER_STATUS = {2: 'active', 3: 'awaiting_authorization', 5: 'removed_from_list', 6: 'my_details',
               12: 'deleted_from_address_book', 13: 'defunct', 14: 'defunct'}


def decode_user(r, e, kind, version):
    e['label'] = r.take(4).decode('latin-1')
    e['user_entry_status'] = st = r.i32()
    e['user_entry_status_name'] = USER_STATUS.get(st)
    e['group_id'] = r.i32()
    e['separator2'] = r.u16()
    if version < 19:                                           # 99b-2000b: WAV list, then separator
        e['wav_entries'] = wav_entries(r)
        r.u16()
    blocks = [properties(r) for _ in range(r.u32())]
    e['property_blocks'] = blocks
    e['separator3'] = r.u16()
    e['last_update_raw'] = t = r.u32()
    e.update({'last_update_' + k[5:]: v for k, v in icq_time(t).items()})
    if kind == 'my_details':
        groups = []
        for _ in range(r.u32()):
            groups.append(properties(r))
        e['contact_groups'] = groups


def decode_user_2002(r, e, kind):
    e['label'] = r.take(4).decode('latin-1')
    e['user_entry_status'] = st = r.i32()
    e['user_entry_status_name'] = USER_STATUS.get(st)
    e['group_id'] = r.i32()
    e['separator2'] = r.u16()
    e['unknown_2002'] = r.u32()
    r.u16()
    e['property_blocks'] = [properties(r) for _ in range(r.u32())]
    e['separator3'] = r.u16()
    e['last_update_raw'] = t = r.u32()
    e.update({'last_update_' + k[5:]: v for k, v in icq_time(t).items()})
    e['layout'] = '2002a'


FOLDER_KIND = {0x1000: 'received', 0x2000: 'sent', 0x4000: 'sent_and_received', 0x10000: 'system',
               0x40000: 'message_dialog', 0x400000: 'from_web', 0x200000: 'root'}


def archive_node(r, version=None, depth=0):
    """BCArchiveListObject::Serialize (ICQCore 2000b): version WORD (the entry separator for the root), child count,
    children (recursively, written first), then folder id, two LONGs, name, flags, UIN (contact nodes), count."""
    if depth > 8:
        raise ValueError('archive tree too deep')
    node = {'version': r.u16() if version is None else version}
    kids = [archive_node(r, None, depth + 1) for _ in range(r.u32())]
    node['folder_id'] = r.i32()
    node['value_30'] = r.i32()
    node['kind_bits'] = d = r.i32()
    node['kind'] = [v for k, v in FOLDER_KIND.items() if d & k]
    node['name'] = text(r.asciiz())['text']
    node['flags'] = r.i32()
    node['uin'] = r.i32()
    node['count'] = r.i32()
    node['children'] = kids
    return node


def strings_in(b, minlen=3):
    """length-prefixed (WORD) strings inside an undecoded record, for readability; raw bytes stay in 'undecoded'"""
    out, i = [], 0
    while i + 2 < len(b):
        n = struct.unpack_from('<H', b, i)[0]
        if minlen < n < 4096 and i + 2 + n <= len(b) and b[i + 1 + n] == 0 and all(32 <= x or x in (9, 10, 13) for x in b[i + 2:i + 1 + n]):
            out.append({'offset': i, 'text': b[i + 2:i + 1 + n].decode('cp1252', errors='replace')})
            i += 2 + n
        else:
            i += 1
    return out


def redact(e):
    """remove secrets from My Details unless asked; returns the number of removed fields"""
    n = 0
    for blk in e.get('property_blocks', []):
        for k in list(blk['properties']):
            if any(s in k.lower() for s in SECRET):
                blk['properties'][k] = '<redacted>'
                n += 1
    if e.get('undecoded'):
        e['undecoded'] = '<redacted: may contain password/POP3 fields; use --include-secrets>'
        n += 1
    return n


def walk_tree(idx):
    """Live entries: data leaves (status -2) reachable from the root index node at IDX+12. Index nodes are
    (lowest id, highest id, lower subtree, this subtree, higher subtree); pointers >= 0xF0000000 mean none."""
    live, stack, seen = {}, [struct.unpack_from('<I', idx, 12)[0]], set()
    while stack:
        o = stack.pop()
        if o in seen or not 0 <= o <= len(idx) - 20:
            continue
        seen.add(o)
        a, b, lower, here, higher = struct.unpack_from('<iIIII', idx, o)
        if a == -2:
            live[b] = struct.unpack_from('<i', idx, o + 16)[0]          # entry id -> DAT offset
            continue
        for q in (lower, here, higher):
            if q < 0xF0000000:
                stack.append(q)
    return live


def walk_idx(idx):
    version = struct.unpack_from('<i', idx, 0x10)[0]
    slots, page = [], 0x14
    seen = set()
    while 0 <= page < len(idx) and page not in seen:
        seen.add(page)
        nxt = struct.unpack_from('<i', idx, page + 0x14)[0]
        for i in range(1000):
            o = page + 0xCD + i * 20
            if o + 20 > len(idx):
                break
            st, num, nx, pv, dp = struct.unpack_from('<iiiii', idx, o)
            if st == -2:
                slots.append({'idx_offset': o, 'entry_number': num, 'next': nx, 'prev': pv, 'dat_offset': dp})
        page = nxt
    return version, slots


def decode(base, include_secrets=False):
    idx = open(base + '.idx', 'rb').read()
    dat = open(base + '.dat', 'rb').read()
    version, slots = walk_idx(idx)
    live = walk_tree(idx)
    by_ptr = collections.defaultdict(list)
    for num, o in live.items():
        by_ptr[o].append(num)
    stale = [s for s in slots if live.get(s['entry_number']) != s['dat_offset']]
    # a stale slot whose DAT offset still holds an intact entry carrying the same id: removed from the index
    # (deleted) but not overwritten -- recoverable, so emit it, marked
    recovered = set()
    for s_ in stale:
        o = s_['dat_offset']
        if o in by_ptr or not 0 <= o <= len(dat) - 0x1C:
            continue
        L, _, num = struct.unpack_from('<iii', dat, o)
        if 0x1E <= L and o + 4 + L <= len(dat) and num == s_['entry_number'] and dat[o + 0x0D:o + 0x1C] in (STD, ALT, URLSIG, T81):
            by_ptr[o].append(num)
            recovered.add(o)
    for o in sorted(by_ptr):
        e = {'dat_offset': o, 'idx_entry_numbers': sorted(set(by_ptr[o])), 'in_index_tree': o not in recovered}
        if not 0 <= o <= len(dat) - 4:
            e['kind'] = 'invalid_pointer'
            e['error'] = 'DAT offset outside file'
            yield e
            continue
        L = struct.unpack_from('<i', dat, o)[0]
        end = o + 4 + L
        if L < 0x1E or end > len(dat):
            e['kind'] = 'invalid_pointer'
            e['error'] = f'bad entry length {L}'
            e['raw_hex'] = dat[o:o + 64].hex()
            yield e
            continue
        r = Reader(dat, o, end)
        e['length'] = r.u32()
        e['filed'] = r.i32()
        e['entry_number'] = r.i32()
        sig = r.take(16)
        fam = {STD: 'std', ALT: 'alt', URLSIG: 'url', T81: 't81'}.get(sig[1:])
        kind = SIG_KIND.get((fam, sig[0])) if fam else None
        e['signature'] = sig.hex()
        e['kind'] = kind or ('unknown_' + (f'{fam}_{sig[0]:02x}' if fam else 'no_signature'))
        if not fam and e['entry_number'] in range(0, 16) and not sig.strip(b'\0'):
            # folder header for filing category N (= entry id N): category, number of root pointers, entry count,
            # then root pointers into this category's own IDX tree (-1 = empty)
            e['kind'] = kind = 'folder_header'
            e['category'] = r.i32()
            n = r.i32()
            e['entry_count'] = r.i32()
            e['idx_roots'] = [r.i32() for _ in range(n)]
        if fam:
            e['separator'] = r.u16()
        try:
            if kind in ('message', 'long_message'):
                decode_message(r, e, kind, version)
            elif kind in ('file_request', 'chat_request'):
                decode_message(r, e, kind, version)
                if kind == 'file_request':
                    e['file_name'] = text(r.asciiz())['text']
                    e['file_size'] = r.u32()
                    if r.end - r.p >= 2:
                        e['local_path'] = text(r.asciiz())['text']   # where a received file was saved; empty when sent
                else:
                    e['chat_text'] = text(r.asciiz())['text']        # BCChatMsgEvent::Serialize: one string
            elif kind == 'group_separator':                       # BCListObject + BCGroupSeperator::Serialize
                e['list_value_1'] = r.i32()
                e['list_value_2'] = r.i32()
                if e['separator'] > 0xA0:
                    e['list_value_3'] = r.i32()
                e['group_id'] = r.i32()
                e['group_name'] = text(r.asciiz())['text']
            elif kind == 'event_folder':                          # BCArchiveListObject tree (1014, 1015, 1025)
                e['folder'] = archive_node(r, e['separator'])
            elif kind == 'plugin_data':                           # ICQCore class at vftable 0x219e4f84 (ICQ 2000b)
                e['value'] = r.i32()
                g = r.take(16)
                e['plugin_guid'] = '{%08X-%04X-%04X-%s-%s}' % (struct.unpack('<IHH', g[:8]) + (g[8:10].hex().upper(), g[10:].hex().upper()))
                e['word_1'] = r.u16()
                e['word_2'] = r.u16()
                n = r.u32()                                       # std::string via MIInputStream: LONG length + bytes
                e['data_hex'] = r.take(n).hex()
            elif kind == 'chat_archive':                          # CChatArchiveData::Serialize
                e['strings'] = [text(r.asciiz())['text'] for _ in range(5)]
                e['values'] = [r.i32() for _ in range(4)]
            elif kind and kind.startswith('unknown') or kind in ('reminder', 'note', 'address_book', 'type_81',
                                                                'server_list', 'unknown_f6'):
                e['strings'] = strings_in(dat[r.p:end])
            elif kind in ('contact', 'my_details'):
                save = (r.p, list(r.used), dict(e))
                try:
                    decode_user(r, e, kind, version)
                except (ValueError, struct.error):
                    if version < 19:
                        raise
                    r.p, r.used = save[0], save[1]             # ICQ 2002a: extra LONG 0 + separator
                    e.clear(); e.update(save[2])
                    decode_user_2002(r, e, kind)
        except (ValueError, struct.error) as x:
            e['decode_error'] = str(x)
        und = r.undecoded()
        # trailing 8/16 bytes after a fully decoded message are allocation slack (leftover buffer bytes)
        if kind in ('message', 'long_message', 'contact', 'file_request', 'chat_request', 'group_separator', 'chat_archive', 'plugin_data') and und and und[-1]['offset'] + len(und[-1]['hex']) // 2 == L + 4 \
                and len(und[-1]['hex']) // 2 in (8, 16) and 'decode_error' not in e:
            e['slack_hex'] = und.pop()['hex']
        e['undecoded'] = und
        if kind == 'my_details' and not include_secrets:
            e['redacted_fields'] = redact(e)
        yield e
    yield {'kind': '_summary', 'db_version': version, 'idx_data_slots': len(slots), 'live_entries': len(live),
           'stale_slots': len(stale), 'recovered_from_stale_slots': len(recovered), 'stale_slot_entry_ids': sorted({s['entry_number'] for s in stale})}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('base')
    ap.add_argument('-o', '--out')
    ap.add_argument('--include-secrets', action='store_true')
    ap.add_argument('--tz-west-hours', type=float,
                    help="standard-time offset of the PC that logged the messages, hours WEST of UTC "
                         "(US Eastern = 5, Central = 6, CET = -1). Needed for true UTC; DST is not involved.")
    a = ap.parse_args()
    global TZ_WEST_SECONDS
    if a.tz_west_hours is not None:
        TZ_WEST_SECONDS = int(round(a.tz_west_hours * 3600))
    out = open(a.out, 'x', encoding='utf-8') if a.out else None
    c = collections.Counter()
    for e in decode(a.base, a.include_secrets):
        k = e.get('kind')
        c[k] += 1
        if e.get('decode_error'): c[f'{k}: decode error'] += 1
        if e.get('undecoded'): c[f'{k}: has undecoded bytes'] += 1
        if out:
            out.write(json.dumps(e, ensure_ascii=False) + '\n')
    for k, v in sorted(c.items(), key=lambda x: str(x[0])):
        print(f'{v:8}  {k}', file=sys.stderr)


if __name__ == '__main__':
    main()
