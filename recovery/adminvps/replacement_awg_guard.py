#!/usr/bin/env python3
"""Independent default-deny filter for a replacement's owned AWG interface.

Installed before the interface is created, retained if egress fails, and only
removed by lifecycle after proving the interface is gone. No global policies.
"""
from __future__ import annotations
import shlex
import subprocess

from replacement_awg_policy import NODE

CHAINS=("INPUT","FORWARD")
class GuardError(ValueError):pass

def tag(node):
    if not NODE.fullmatch(node.name):
        raise GuardError("Replacement-only guard")
    return "mneby-replacement-awg-"+node.name

def rules(node):
    mark=["-m","comment","--comment",tag(node)+"-guard"]
    return [("INPUT",["-i","awg0","-p","icmp","--icmp-type","echo-request",*mark,"-j","ACCEPT"]),
            ("INPUT",["-i","awg0",*mark,"-j","DROP"]),
            ("FORWARD",["-i","awg0",*mark,"-j","DROP"]),
            ("FORWARD",["-o","awg0",*mark,"-j","DROP"])]

def call(runner,op,chain,args=(),*,check=True):
    return runner(["iptables","-w","5","-t","filter",op,chain,*args],check=check,
                  capture_output=True,text=True,timeout=12)

def entries(chain,runner):
    items=[]
    for line in call(runner,"-S",chain).stdout.splitlines():
        words=shlex.split(line)
        if words[:2]==["-A",chain]:
            items.append(words[2:])
    return items

def marker(words):
    comments=[words[i+1] for i,v in enumerate(words[:-1]) if v=="--comment"]
    return comments[0] if len(comments)==1 else None

def owned(node,runner):
    mark=tag(node)+"-guard"
    return [(chain,args) for chain in CHAINS for args in entries(chain,runner) if marker(args)==mark]

def verify(node,*,approval=None,runner=subprocess.run):
    expected=rules(node);mark=tag(node);guard=mark+"-guard"
    if len(owned(node,runner))!=len(expected) or any(call(runner,"-C",c,a,check=False).returncode!=0 for c,a in expected):
        raise GuardError("AWG independent isolation guard absent or modified")
    # The only rules permitted before the guard are the node's scoped egress
    # entries. Other firewall policies stay after our default-deny interface
    # rules, so a broad host ACCEPT cannot silently bypass the guard.
    for chain in CHAINS:
        row=entries(chain,runner)
        n=sum(c==chain for c,_ in expected)
        index=0
        while index<len(row) and marker(row[index])==mark:
            index+=1
        if index:
            if approval is None:
                raise GuardError("Unexpected egress before first isolation guard")
            from replacement_awg_egress import rules as egress_rules
            scoped=[args for t,c,args in egress_rules(node,approval["approved_pool"],approval["approved_egress"])
                    if t=="filter" and c==chain]
            if index!=len(scoped) or any(call(runner,"-C",chain,a,check=False).returncode!=0 for a in scoped):
                raise GuardError("Unexpected scoped filter rule before isolation guard")
        if [marker(v) for v in row[index:index+n]]!=[guard]*n:
            raise GuardError("AWG isolation rule order drifted")
        # The INPUT echo exception must precede the INPUT drop.
        if chain=="INPUT" and "-j" in row[index] and row[index][row[index].index("-j")+1]!="ACCEPT":
            raise GuardError("AWG ICMP exception order drifted")

def remove(node,*,runner=subprocess.run):
    for chain,args in reversed(owned(node,runner)):
        call(runner,"-D",chain,args)
    if owned(node,runner):
        raise GuardError("Isolation guard cleanup incomplete")

def install(node,*,runner=subprocess.run):
    if owned(node,runner):
        raise GuardError("Unexpected stale isolation guard; cleanup first")
    try:
        for chain,args in reversed(rules(node)):
            call(runner,"-I",chain,["1",*args])
        verify(node,runner=runner)
    except BaseException:
        remove(node,runner=runner)
        raise
