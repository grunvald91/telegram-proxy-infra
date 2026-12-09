#!/usr/bin/env python3
"""Offline renderer for the narrowly scoped OpenAI Sites rule.

Does not edit/reload a live service. Separate input is the authoritative shared
policy, not a customer's profile. Publish DNS only after TLS on each egress is
verified. Keep private site names out of artifacts and logs.
"""
import argparse
import json
import re
from pathlib import Path

ROOT = 'chatgpt.site'
ADDITIONS = frozenset((ROOT, '*.' + ROOT))
LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
HOST_PATTERN = rf'(?:{LABEL}[.])*chatgpt[.]site'
RULE_PATTERN = re.compile(r'(?:\*\.)?[a-z0-9-]+(?:[.][a-z0-9-]+)+\Z')
DNS_PATTERN = '(?i)^' + HOST_PATTERN + '[.]$'
SNI_PATTERN = '(?i)^' + HOST_PATTERN + '$'

def apply_shared(rules):
    if (not isinstance(rules, list) or not rules or len(rules)>30000
        or any(not isinstance(rule, str) or len(rule)>253
               or not RULE_PATTERN.fullmatch(rule) for rule in rules)
        or len(set(rules)) != len(rules)):
        raise ValueError('invalid_shared_policy')
    return sorted(set(rules) | ADDITIONS)

def probe_config():
    check = re.compile(SNI_PATTERN)
    dns = re.compile(DNS_PATTERN)
    for name in ('chatgpt.site', 'one.chatgpt.site', 'one.two.chatgpt.site', 'UPPER.ChatGPT.Site'):
        assert check.fullmatch(name) and dns.fullmatch(name + '.')
    for name in ('evilchatgpt.site', 'chatgpt.site.example.org', 'chatgptxsite',
                 '-app.chatgpt.site', 'app-.chatgpt.site', 'a..chatgpt.site',
                 'a'*64 + '.chatgpt.site','chatgpt.com'):
        assert not check.fullmatch(name) and not dns.fullmatch(name + '.')
    example=['openai.com','*.openai.com','other.invalid']
    candidate=apply_shared(example)
    assert set(candidate)-set(example)==ADDITIONS
    assert set(example)<=set(candidate) and apply_shared(candidate)==candidate
    try:
        apply_shared(example+['*'])
    except ValueError:
        pass
    else:
        raise AssertionError('broad malformed input accepted')

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--input',type=Path)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    probe_config()
    if args.check:
        print('CHATGPT_SITES_EXACT_AND_NESTED_BOUNDARIES=PASS')
    elif args.input and args.output and args.input.resolve()!=args.output.resolve():
        original=json.loads(args.input.read_text())
        updated=apply_shared(original)
        args.output.write_text(json.dumps(updated,separators=(',',':'))+'\n')
    else:
        parser.error('use --check or distinct --input and --output')

if __name__ == '__main__':
    main()
