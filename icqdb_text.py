#!/usr/bin/env python3
"""icqdb_text - readable per-contact transcripts from icqdb.py JSON output.

One UTF-8 text file per contact UIN, events in time order. Contact names come from the contact record (NickName,
else First/Last), else the message-archive nickname (IDX 1025), else the UIN. Times are shown in the given IANA
zone (with DST), computed from the decoded true UTC (run icqdb.py with --tz-west-hours).

Usage: icqdb_text.py DECODED.jsonl OUTDIR --zone America/New_York [--owner-name me]
"""
import argparse, collections, datetime, json, os, re, zoneinfo

EVENT_LABEL = {'url': 'URL', 'auth_request': 'authorization request', 'auth_denied': 'authorization denied',
               'auth_granted': 'authorization granted', 'server_message': 'server message',
               'you_were_added': 'you were added', 'web_pager': 'web pager', 'email_express': 'e-mail express',
               'contacts': 'contacts', 'greeting_card': 'greeting card'}


def safe(name):
    return re.sub(r'[<>:"/\\|?*\x00-\x1f]', '_', name).strip(' .') or '_'


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('jsonl')
    ap.add_argument('outdir')
    ap.add_argument('--zone', required=True)
    ap.add_argument('--owner-name', default='me')
    a = ap.parse_args()
    zone = zoneinfo.ZoneInfo(a.zone)
    es = [json.loads(l) for l in open(a.jsonl, encoding='utf-8')]
    names = {}
    for e in es:                                                   # archive nicknames first, contact records override
        if e.get('kind') == 'event_folder':
            def walk(n):
                if n.get('uin') and n.get('name'):
                    names.setdefault(n['uin'], n['name'])
                for k in n.get('children', []):
                    walk(k)
            walk(e['folder'])
    for e in es:
        if e.get('kind') == 'contact':
            for blk in e.get('property_blocks', []):
                p = blk['properties']
                if p.get('UIN'):
                    nm = p.get('NickName') or ' '.join(x for x in (p.get('FirstName'), p.get('LastName')) if x)
                    if nm:
                        names[int(p['UIN'])] = nm
    by = collections.defaultdict(list)
    for e in es:
        if e.get('kind') in ('message', 'long_message', 'file_request', 'chat_request') and e.get('uin') is not None:
            if 'time_utc' not in e:
                raise SystemExit('decode was run without --tz-west-hours; true UTC unknown')
            by[e['uin']].append(e)
    os.makedirs(a.outdir, exist_ok=False)
    used = set()
    for uin, evs in sorted(by.items()):
        nm = names.get(uin, str(uin))
        fn = safe(f'{nm} ({uin})' if nm != str(uin) else str(uin)) + '.txt'
        assert fn.lower() not in used
        used.add(fn.lower())
        lines = [f'ICQ conversation with {nm} (UIN {uin}) - {len(evs)} events', f'Times: {a.zone}, from true UTC', '']
        for e in sorted(evs, key=lambda e: (e['time_utc'], e['dat_offset'])):
            t = datetime.datetime.strptime(e['time_utc'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=datetime.timezone.utc)
            loc = t.astimezone(zone).strftime('%Y-%m-%d %H:%M:%S %Z')
            who = a.owner_name if e.get('direction') == 'sent' else nm
            k = e['kind']
            if k == 'file_request':
                body = f"[file] {e.get('file_name', '')} ({e.get('file_size')} bytes)" + (f" - {e['text']}" if e.get('text') else '')
            elif k == 'chat_request':
                body = '[chat request] ' + e.get('text', '')
            elif e.get('subtype_name') == 'url':
                body = f"[URL] {e.get('url', '')}" + (f" - {e['description']}" if e.get('description') else '')
            elif e.get('subtype_name') not in (None, 'message'):
                body = f"[{EVENT_LABEL.get(e['subtype_name'], e['subtype_name'])}] {e.get('text', '')}"
            else:
                body = e.get('text_utf8') or e.get('text', '')
            flags = []
            if e.get('in_index_tree') is False:
                flags.append('unread')
            if e.get('in_deleted_items'):
                flags.append('deleted')
            tag = f" ({', '.join(flags)})" if flags else ''
            lines.append(f'[{loc}] {who}{tag}: ' + body.replace('\r\n', '\n').replace('\n', '\n    '))
        with open(os.path.join(a.outdir, fn), 'x', encoding='utf-8', newline='\n') as fh:
            fh.write('\n'.join(lines) + '\n')
    print(f'{len(by)} contacts, {sum(len(v) for v in by.values())} events -> {a.outdir}')


if __name__ == '__main__':
    main()
