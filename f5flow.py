#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
f5flow.py - Mapa interativo do fluxo de trafego das aplicacoes F5 BIG-IP

Le a configuracao do BIG-IP (qkview, bigip.conf ou diretorio extraido),
analisa virtual servers, LTM policies, iRules, pools, nodes e data-groups,
e gera um HTML interativo (fluxograma) com o caminho de cada aplicacao:

    FQDN -> [NAT/firewall | Internet direto] -> Virtual Server -> LTM Policy / iRule
         -> condicao -> Pool / Node / Redirect / WAF -> Membros

So o qkview/bigip.conf e obrigatorio. DNS e NAT sao opcionais e independentes.

Uso basico:
    python f5flow.py cliente.qkview -o fluxo.html --csv fluxos.csv

Com firewall na frente (qualquer fabricante suportado) e DNS:
    python f5flow.py cliente.qkview \
        --nat backup_firewall.conf \
        --fqdns fqdns.csv \
        -o fluxo.html --csv fluxos.csv

VS com IP publico, sem firewall na frente (so DNS):
    python f5flow.py cliente.qkview --zone zona.txt --origin cliente.com.br -o fluxo.html

Entradas do F5 (podem ser combinadas, varios arquivos):
    - qkview (.qkview / .tar.gz)  -> extrai bigip.conf e bigip_base.conf de config/ e config/partitions/*/
    - diretorio                   -> procura todos os bigip.conf e bigip_base.conf recursivamente
    - arquivo .conf               -> lido diretamente
    - modo do WAF (opcional)      -> ja vem do asm_module.xml do qkview; se faltar, JSON de /mgmt/tm/asm/policies (ver README, 3.1)

NAT de entrada (--nat, repetivel; o tipo e detectado pelo conteudo ou informado
como tipo:arquivo):
    fortigate  backup do FortiGate ("config firewall vip")
    paloalto   PAN-OS/Panorama em formato set ("set cli config-output-format set" + "show")
    asa        Cisco ASA/FTD ("show running-config"): object NAT, twice NAT, static legado
    csv        qualquer outro equipamento: nome,ip_publico,porta_publica,ip_interno,porta_interna[,dispositivo]
               (tambem via --nat-csv)
  Para outro fabricante, crie parse_<x>(text) devolvendo nat_rule(...) e registre em NAT_PARSERS.

Exposicao de cada VS (aparece no fluxo, na lista e no CSV):
    via NAT        uma regra de NAT aponta para o IP/porta do VS
    IP publico     VS com IP roteavel na internet e sem NAT -> no "Internet" antes do VS
    interno        IP privado sem NAT (so classificado assim quando ha dados de NAT)

DNS (opcional):
    --fqdns      CSV: fqdn,ip   (ip pode ser um nome para CNAME)
    --zone       arquivo de zona BIND (A/AAAA/CNAME); use --origin se nao houver $ORIGIN
    O FQDN e ligado a regra de NAT (IP externo) ou direto ao VS (IP do VS).

Outras opcoes:
    --comparar ARQ  compara com um segundo equipamento (dois qkviews na entrada fazem o mesmo)
    --modo M        standalone ou cluster; sem ela, a relacao e deduzida dos device groups
    --anonimizar    troca nomes, IPs, hosts e certificados por valores ficticios consistentes
    --sem-config    omite a configuracao bruta e o codigo das iRules
    --csv           exporta uma linha por caminho (VS x mecanismo x condicao x destino)
    --json          exporta o grafo bruto
    --libs DIR      outra pasta com cytoscape.min.js, dagre.min.js e cytoscape-dagre.js

Sem dependencias externas (apenas biblioteca padrao). O HTML embute as bibliotecas da
pasta libs/, que deve ficar ao lado do script, e abre sem internet. Senhas, chaves,
tokens e passphrases reconhecidos sao sempre mascarados.

Limitacoes conhecidas:
    - A analise de iRules e heuristica (TCL nao e executado). Condicoes de
      if/elseif/switch sao reconstruidas a partir da estrutura de chaves; o
      painel de detalhes mostra o codigo com as linhas relevantes destacadas.
    - A ordem de execucao segue os eventos do BIG-IP. Condicoes que dependem de
      variaveis definidas em outra iRule nao sao avaliadas.
    - Os pontos desprotegidos vem so da configuracao: trafego real, assinaturas do
      WAF e excecoes dentro da politica ASM nao sao avaliados.
    - "habilitado" em um membro e so configuracao; o qkview lido nao traz a saude.
    - Destinos dinamicos (pool $var, pool [class ...]) aparecem como "dinamico";
      quando o iRule usa um data-group cujos valores sao pools, eles sao ligados.
"""

import argparse
import csv
import datetime as _dt
import hashlib
import html
import ipaddress
import json
import re
import secrets
import socket
import sys
import tarfile
import textwrap
from collections import Counter
from pathlib import Path

# ---------------------------------------------------------------------------
# Parser do formato tmsh (bigip.conf)
# ---------------------------------------------------------------------------

TCL_HEADERS = ("ltm rule", "gtm rule", "rule ")
TOKEN_RE = re.compile(r'"(?:\\.|[^"\\])*"|[{}]|\n|[^\s{}"]+')
CONF_RE = re.compile(r'(?:^|/)config/(?:partitions/[^/]+/)?bigip(?:_base)?\.conf$')


def _match_brace(text, start, tcl):
    """Retorna o indice da chave que fecha a que esta em text[start]."""
    depth, i, n, inq = 0, start, len(text), False
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if inq:
            if c == '"':
                inq = False
        elif c == '"' and not tcl:
            inq = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def split_objects(text):
    """Divide o arquivo em objetos de primeiro nivel: [(header, body)]."""
    objs, i, n = [], 0, len(text)
    while i < n:
        while i < n and text[i] in " \t\r\n":
            i += 1
        if i >= n:
            break
        if text[i] == "#":
            j = text.find("\n", i)
            i = n if j < 0 else j + 1
            continue
        j = i
        while j < n and text[j] not in "{\n":
            j += 1
        if j >= n or text[j] == "\n":
            i = j + 1
            continue
        header = text[i:j].strip()
        k = _match_brace(text, j, header.startswith(TCL_HEADERS))
        objs.append((header, text[j + 1:k]))
        i = k + 1
    return objs


def unquote(s):
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1].replace('\\"', '"')
    return s


def header_tokens(header):
    return [unquote(t) for t in re.findall(r'"(?:\\.|[^"\\])*"|\S+', header)]


def parse_block(tokens, i=0):
    """Converte tokens em lista de (palavras, filho|None)."""
    items, cur = [], []
    while i < len(tokens):
        t = tokens[i]
        if t == "\n":
            if cur:
                items.append((cur, None))
                cur = []
            i += 1
        elif t == "{":
            child, i = parse_block(tokens, i + 1)
            items.append((cur, child))
            cur = []
        elif t == "}":
            if cur:
                items.append((cur, None))
            return items, i + 1
        else:
            cur.append(unquote(t))
            i += 1
    if cur:
        items.append((cur, None))
    return items, i


def parse_body(body):
    return parse_block(TOKEN_RE.findall(body))[0]


def kv(items, key):
    for words, ch in items or []:
        if words and words[0] == key and ch is None:
            return words[1:]
    return None


def kv1(items, key, default=None):
    v = kv(items, key)
    return " ".join(v) if v else default


def sub(items, key):
    for words, ch in items or []:
        if words and words[0] == key and ch is not None:
            return ch
    return None


def listed(items):
    out = []
    for words, ch in items or []:
        if ch is not None:
            out.append(" ".join(words))
        else:
            out.extend(words)
    return out


def flat_words(items):
    out = []
    for words, ch in items or []:
        if ch is None:
            out.extend(words)
        elif words and words[0] == "values":
            out.append("{" + " | ".join(listed(ch)) + "}")
        else:
            out.extend(words)
            out.extend(flat_words(ch))
    return out


def find_values(items, key):
    out = []
    for words, ch in items or []:
        if words and words[0] == key and ch is None and len(words) > 1:
            out.append(" ".join(words[1:]))
        if ch is not None:
            out.extend(find_values(ch, key))
    return out


# ---------------------------------------------------------------------------
# Utilitarios de nomes, enderecos e portas
# ---------------------------------------------------------------------------

SERVICES = {
    "any": "0", "http": "80", "https": "443", "ftp": "21", "ssh": "22",
    "telnet": "23", "smtp": "25", "domain": "53", "pop3": "110",
    "imap": "143", "snmp": "161", "ldap": "389", "ldaps": "636",
    "imaps": "993", "pop3s": "995", "ms-sql-s": "1433", "mysql": "3306",
    "rdp": "3389", "webcache": "8080", "http-alt": "8080", "www": "80",
}


def full(name, part="Common"):
    name = unquote(name or "")
    if not name or name == "none" or name.startswith("/"):
        return name
    return "/%s/%s" % (part, name)


def ref(name, part="Common"):
    """Referencia opcional a outro objeto: nome completo ou None."""
    f = full(name, part)
    return f if f and f != "none" else None


def part_of(name):
    return name.split("/")[1] if name.startswith("/") and name.count("/") >= 2 else "Common"


def base(name):
    return (name or "").rstrip("/").split("/")[-1]


def short(name):
    """Nome curto: so o basename se estiver em /Common."""
    if name.startswith("/Common/"):
        return name[len("/Common/"):]
    return name.lstrip("/")


def resolve(table, name, part):
    f = full(name, part)
    if f in table:
        return f
    alt = "/Common/" + base(name)
    if alt in table:
        return alt
    return f


def port_num(p):
    p = str(p or "").strip()
    if p.isdigit():
        return p
    if p in SERVICES:
        return SERVICES[p]
    try:
        return str(socket.getservbyname(p))
    except (OSError, TypeError):
        return p


def split_addr_port(s):
    """'/Common/10.1.1.10%2:https' -> ('10.1.1.10%2', '443')"""
    s = (s or "").split("/")[-1]
    m = re.match(r"^([\d.]+(?:%\d+)?):(\S+)$", s)
    if m:
        return m.group(1), port_num(m.group(2))
    if s.count(":") == 1:
        a, p = s.split(":")
        return a, port_num(p)
    m = re.match(r"^(.+)\.(\w+)$", s)
    if m and ":" in m.group(1):
        return m.group(1), port_num(m.group(2))
    return s, ""


def strip_rd(ip):
    return (ip or "").split("%")[0]


def ip_in(ip, spec):
    """ip pertence a 'a.b.c.d', 'a-b' ou 'a.b.c.d/nn'."""
    ip = strip_rd(ip)
    spec = (spec or "").strip()
    if not ip or not spec:
        return False
    if ip == spec:
        return True
    try:
        addr = ipaddress.ip_address(ip)
        if "-" in spec:
            lo, hi = spec.split("-", 1)
            return ipaddress.ip_address(lo.strip()) <= addr <= ipaddress.ip_address(hi.strip())
        if "/" in spec:
            return addr in ipaddress.ip_network(spec, strict=False)
        if " " in spec:  # mascara estilo Fortigate "10.0.0.0 255.255.255.0"
            net, mask = spec.split()[:2]
            return addr in ipaddress.ip_network("%s/%s" % (net, mask), strict=False)
    except ValueError:
        return False
    return False


def port_match(vs_port, spec):
    if not spec or vs_port in ("", "0"):
        return True
    for part in spec.replace(",", " ").split():
        if "-" in part:
            a, b = part.split("-", 1)
            if a.isdigit() and b.isdigit() and vs_port.isdigit() and int(a) <= int(vs_port) <= int(b):
                return True
        elif part == vs_port:
            return True
    return False


def is_public(ip):
    try:
        return ipaddress.ip_address(strip_rd(ip)).is_global
    except ValueError:
        return False


def is_ip(s):
    try:
        ipaddress.ip_address(strip_rd(s))
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Modelo da configuracao F5
# ---------------------------------------------------------------------------


def monitor_spec(items):
    """Monitores de um pool, membro ou node: 'a', 'a and b' ou 'min N of { a b }'."""
    names, need = [], ""
    for words, ch in items or []:
        if words and words[0] == "monitor":
            rest = words[1:]
            if rest[:1] == ["min"] and len(rest) > 1:
                need, rest = rest[1], rest[2:]
            names = [full(w) for w in rest + listed(ch) if w not in ("and", "of", "none")]
    text = ", ".join(short(n) for n in names) or "nenhum"
    if need:
        text = "minimo de %s de %d: %s" % (need, len(names), text)
    elif len(names) > 1:
        text += " (todos precisam responder)"
    return {"names": names, "min": need, "text": text}


class F5Config:
    def __init__(self, anon=None):
        self.virtuals, self.pools, self.nodes = {}, {}, {}
        self.policies, self.irules, self.datagroups = {}, {}, {}
        self.profiles, self.monitors, self.persist, self.snatpools = {}, {}, {}, {}
        # seguranca: AFM, ASM e perfis de protecao
        self.fw_policies, self.fw_rulelists, self.fw_lists = {}, {}, {}
        self.asm_policies, self.sec_profiles = {}, {}
        self.fw_global = {"enforced": None, "staged": None, "ipi": None}
        self.route_domains, self.partition_rd, self.provision = {}, {}, {}
        self.sources = []
        self.objects = {}  # (tipo tmsh, nome) -> corpo, para a comparacao
        self.ip_intel, self.pool_status = {}, {}
        self.has_base = self.has_global = False
        # enderecos do proprio equipamento e grupos de sincronismo, para a comparacao
        self.own_ips, self.arp_off = [], set()  # [(tipo, nome, ip, flutuante)]
        self.device_groups, self.device, self.has_cm = {}, "", False
        self.ident = {"host": "", "version": "", "date": "", "files": []}
        self.anon = anon

    # -- carga -------------------------------------------------------------
    def load(self, label, text):
        m = re.search(r"^#\s*TMSH-VERSION:\s*([\w.]+)", text[:4000], re.M)
        if m:
            self.ident["version"] = self.ident["version"] or m.group(1)
        text = mask_secrets(text)
        if self.anon:
            label, text = self.anon.text(label), self.anon.text(text)
        self.sources.append(label)
        if text.startswith("<PL_POLICIES>"):
            self.load_asm_table(text)
            return
        if text.lstrip("\ufeff \r\n\t").startswith("{"):
            try:
                self.load_asm_json(text.lstrip("\ufeff"))
            except (ValueError, AttributeError) as exc:
                print("aviso: %s nao e uma resposta JSON valida da API do ASM: %s" % (label, exc), file=sys.stderr)
            return
        if "status.availability-state" in text:
            self.load_status(text)
            return
        for header, body in split_objects(text):
            toks = header_tokens(header)
            if len(toks) < 2:
                continue
            if toks[0] == "ltm" and toks[1] == "data-group" and re.search(SECRET_NAME, toks[-1], re.I):
                body = re.sub(r"(?m)^(\s*data[ \t]+)\S.*$", r"\1***", re.sub(r"(?m)^(\s{8,})[^\s{}]+(?= \{)", r"\1***", body))
            kind_ = " ".join(toks[:-1])
            if len(toks) > 2 and any(kind_ == p or kind_.startswith(p + " ") for _t, ps in COMPARE for p in ps):
                self.objects[(kind_, full(toks[-1]))] = body
            raw = "%s {%s}" % (header, body)
            if toks[0] in ("security", "asm", "net", "sys", "auth", "cm"):
                try:
                    self._security(toks, body, raw)
                except Exception as exc:
                    print("aviso: falha ao interpretar '%s': %s" % (header, exc), file=sys.stderr)
                continue
            if toks[0] != "ltm" or len(toks) < 3:
                continue
            kind = toks[1]
            try:
                if kind == "rule":
                    name = full(toks[2])
                    self.irules[name] = {"name": name, "code": body.strip("\n"), "raw": raw}
                    continue
                items = parse_body(body)
                if kind == "virtual":
                    self._virtual(full(toks[2]), items, raw)
                elif kind == "pool":
                    self._pool(full(toks[2]), items, raw)
                elif kind == "node":
                    name = full(toks[2])
                    self.nodes[name] = {
                        "address": kv1(items, "address") or kv1(sub(items, "fqdn"), "name") or base(name),
                        "monitor": monitor_spec(items)["names"], "raw": raw,
                    }
                elif kind == "policy":
                    self._policy(full(toks[2]), items, raw)
                elif kind == "data-group" and len(toks) >= 4:
                    self._datagroup(full(toks[3]), toks[2], items, raw)
                elif kind == "profile" and len(toks) >= 4:
                    name = full(toks[3])
                    self.profiles[name] = {
                        "type": toks[2], "raw": raw,
                        "certs": sorted(set(base(c) for c in find_values(items, "cert") if c != "none")),
                        "parent": ref(kv1(items, "defaults-from"), part_of(name)),
                        "options": listed(sub(items, "options")) if sub(items, "options") is not None else kv(items, "options"),
                        "ciphers": kv1(items, "ciphers"), "cipher_group": ref(kv1(items, "cipher-group"), part_of(name)),
                        "stream": (kv1(items, "source", ""), kv1(items, "target", "")) if toks[2] == "stream" else None,
                    }
                elif kind == "monitor" and len(toks) >= 4:
                    self.monitors[full(toks[3])] = {
                        "type": toks[2], "send": kv1(items, "send", ""), "recv": kv1(items, "recv", ""), "raw": raw,
                    }
                elif kind == "persistence" and len(toks) >= 4:
                    self.persist[full(toks[3])] = {"type": toks[2], "raw": raw}
                elif kind == "snat-translation":
                    self.own_ips.append(("SNAT", full(toks[2]), kv1(items, "address") or base(toks[2]), True))
                elif kind == "nat":
                    self.own_ips.append(("NAT", full(toks[2]), kv1(items, "translation-address", ""), True))
                elif kind == "virtual-address":
                    if kv1(items, "arp") == "disabled":
                        self.arp_off.add(kv1(items, "address") or base(toks[2]))
                elif kind == "snatpool":
                    self.snatpools[full(toks[2])] = {"members": listed(sub(items, "members")), "raw": raw}
            except Exception as exc:  # nunca derruba a analise por um objeto
                print("aviso: falha ao interpretar '%s': %s" % (header, exc), file=sys.stderr)

    def load_status(self, text):
        """Estado real dos membros: saida de 'tmsh show ltm pool members field-fmt'."""
        for header, body in split_objects(text):
            toks = header_tokens(header)
            if toks[:2] != ["ltm", "pool"] or len(toks) < 3:
                continue
            pool = full(toks[2])
            for words, ch in sub(parse_body(body), "members") or []:
                if words and ch:
                    self.pool_status[(pool, full(words[0], part_of(pool)))] = {
                        "state": kv1(ch, "status.availability-state", ""), "enabled": kv1(ch, "status.enabled-state", ""),
                        "reason": kv1(ch, "status.status-reason", "")}

    def _security(self, toks, body, raw):
        """Objetos fora do LTM que definem a protecao dos virtual servers."""
        t2, t3 = tuple(toks[:2]), tuple(toks[:3])
        name = full(toks[-1])
        part = part_of(name)
        if t3 == ("security", "firewall", "global-rules"):
            items = parse_body(body)
            self.has_global = True
            for key, attr in (("enforced", "enforced-policy"), ("staged", "staged-policy")):
                self.fw_global[key] = ref(kv1(items, attr)) or self.fw_global[key]
        elif t3 == ("security", "ip-intelligence", "global-policy"):
            self.fw_global["ipi"] = ref(kv1(parse_body(body), "ip-intelligence-policy"))
        elif t3 == ("security", "ip-intelligence", "policy") and len(toks) == 4:
            items = parse_body(body)
            cats = ["%s: %s" % (w[0], kv1(ch, "action", "padrao")) for w, ch in sub(items, "blacklist-categories") or [] if w]
            self.ip_intel[name] = {"raw": raw, "action": kv1(items, "default-action", "drop"), "cats": cats}
        elif t3 in (("security", "firewall", "policy"), ("security", "firewall", "rule-list")) and len(toks) == 4:
            items = parse_body(body)
            table = self.fw_policies if toks[2] == "policy" else self.fw_rulelists
            table[name] = {"name": name, "raw": raw, "description": kv1(items, "description", ""),
                           "rules": [self._fw_rule(w[0], ch, part) for w, ch in sub(items, "rules") or [] if w and ch is not None]}
        elif toks[-2] in ("address-list", "port-list") and (toks[0] == "net" or toks[1] in ("firewall", "shared-objects")):
            self.fw_lists[(toks[-2], name)] = [
                (words[0], [full(v, part) for v in listed(ch)] if words[0] in ("address-lists", "port-lists") else listed(ch))
                for words, ch in parse_body(body) if words and ch]
        elif t3 == ("security", "dos", "profile") and len(toks) == 4:
            self.sec_profiles[name] = "dos"
        elif t3 == ("security", "bot-defense", "profile") and len(toks) == 4:
            self.sec_profiles[name] = "bot"
        elif t3 == ("security", "bot-defense", "asm-profile") and len(toks) == 4:
            self.sec_profiles[name] = "asm"  # acompanha a politica ASM; nao e defesa contra bots
        elif t2 == ("asm", "policy"):
            items = parse_body(body)
            words = [w[0] for w, ch in items if len(w) == 1 and ch is None]
            # listagem recursiva a partir de / mostra 'Particao/politica', sem a barra inicial
            name = "/" + toks[2] if "/" in toks[2] and not toks[2].startswith("/") else name
            self._asm(name, raw, kv1(items, "blocking-mode", ""),
                      "inactive" in words if {"active", "inactive"} & set(words) else None)
        elif t2 == ("sys", "global-settings"):
            self.has_base = True
            self.ident["host"] = kv1(parse_body(body), "hostname", "") or self.ident["host"]
        elif t2 == ("cm", "device"):
            items = parse_body(body)
            self.has_cm = True
            if kv1(items, "self-device") == "true":
                self.device = name
                self.ident["host"] = self.ident["host"] or kv1(items, "hostname", "") or base(name)
        elif t2 == ("cm", "device-group"):
            items = parse_body(body)
            self.has_cm = True
            self.device_groups[name] = {"type": kv1(items, "type", "sync-only"), "asm": kv1(items, "asm-sync", "disabled") == "enabled",
                                        "devices": sorted(full(d) for d in listed(sub(items, "devices")))}
        elif t2 == ("net", "self") and len(toks) == 3:
            items = parse_body(body)
            group = base(kv1(items, "traffic-group", "traffic-group-local-only"))
            self.own_ips.append(("self IP", name, kv1(items, "address", "").split("/")[0], group not in ("traffic-group-local-only", "none")))
        elif t2 == ("sys", "management-ip") and len(toks) == 3:
            self.own_ips.append(("IP de gerencia", "", toks[2].split("/")[0], False))
        elif t2 == ("net", "route-domain"):
            self.has_base = True
            items = parse_body(body)
            self.route_domains[kv1(items, "id") or base(name)] = {
                "enforced": ref(kv1(items, "fw-enforced-policy"), part), "staged": ref(kv1(items, "fw-staged-policy"), part),
                "ipi": ref(kv1(items, "ip-intelligence-policy"), part)}
        elif t2 == ("sys", "provision") and len(toks) > 2:
            self.provision[toks[2]] = kv1(parse_body(body), "level", "none")
        elif t2 == ("auth", "partition") and len(toks) > 2:
            self.partition_rd[toks[2]] = kv1(parse_body(body), "default-route-domain", "0")

    def _asm(self, name, raw, mode, inactive):
        """Junta o que cada fonte (qkview, arquivo complementar) informa sobre a politica ASM."""
        p = self.asm_policies.setdefault(name, {"raw": raw, "mode": "", "inactive": False})
        p["mode"] = mode or p["mode"]
        p["inactive"] = p["inactive"] if inactive is None else inactive
        p["raw"] = max(p["raw"], raw, key=len)

    def load_asm_table(self, text):
        """Tabela PL_POLICIES do asm_module.xml do qkview (lida por texto: o XML pode vir malformado)."""
        for row in re.findall(r"<row>(.*?)</row>", text, re.S):
            f = {k: html.unescape(v).strip() for k, v in re.findall(r"<(\w+)>([^<]*)</\1>", row)}
            name, flag = f.get("name", ""), f.get("flg_disable_rejects")
            # flg_disable_rejects: 1 = nao rejeita (transparente), 0 = bloqueia
            mode = {"0": "enabled", "1": "disabled"}.get(flag, "")
            if name.startswith("/") and not self.asm_policies.get(name, {}).get("mode"):
                self._asm(name, "%s\nflg_disable_rejects: %s" % (name, flag), mode, None)

    def load_asm_json(self, text):
        """Resposta da API REST /mgmt/tm/asm/policies."""
        for it in json.loads(text).get("items", []):
            if it.get("fullPath"):
                raw = "\n".join("%s: %s" % (k, it[k]) for k in ("fullPath", "enforcementMode", "active") if k in it)
                self._asm(it["fullPath"], raw, {"blocking": "enabled", "transparent": "disabled"}.get(it.get("enforcementMode"), ""),
                          not it["active"] if "active" in it else None)

    def old_tls(self, pname):
        """TLS 1.0/1.1 que o perfil client-ssl nao desabilita: (versoes, cipher string ou grupo)."""
        vals, seen, p = {}, set(), pname
        while p in self.profiles and p not in seen:
            seen.add(p)
            for k in ("options", "ciphers", "cipher_group"):
                if vals.get(k) is None:
                    vals[k] = self.profiles[p][k]
            p = self.profiles[p]["parent"]
        opts, ciphers = vals.get("options") or [], (vals.get("ciphers") or "").upper()
        if "no-tls" in opts:
            return [], ""
        toks = [] if vals.get("cipher_group") else [t for t in re.split(r"[:,\s]+", ciphers) if t]
        wanted = [t for t in toks if t[0] not in "!-@"]
        if wanted and all(re.search(r"TLSV1_[23]", t) for t in wanted):
            return [], ""
        left = [v for v, opt, cs in (("1.0", "no-tlsv1", "TLSV1"), ("1.1", "no-tlsv1.1", "TLSV1_1"))
                if opt not in opts and "!" + cs not in toks and "-" + cs not in toks]
        custom = vals.get("cipher_group") or ("" if ciphers in ("", "DEFAULT") else vals["ciphers"])
        return left, custom

    @staticmethod
    def _fw_rule(name, items, part):
        def side(key):
            return [(w[0], [full(v, part) for v in listed(ch)] if w[0] in ("address-lists", "port-lists") else listed(ch))
                    for w, ch in sub(items, key) or [] if w and ch]
        return {"name": name, "action": kv1(items, "action", ""), "proto": kv1(items, "ip-protocol", "any"),
                "src": side("source"), "dst": side("destination"), "log": kv1(items, "log", "no") == "yes",
                "status": kv1(items, "status", "enabled"), "schedule": ref(kv1(items, "schedule"), part),
                "list": ref(kv1(items, "rule-list"), part), "description": kv1(items, "description", ""),
                "irule": ref(kv1(items, "irule"), part)}

    def fw_rules(self, policy):
        """Regras de uma politica AFM, na ordem, com as rule-lists expandidas."""
        out = []
        for r in policy["rules"]:
            if not r["list"]:
                out.append(r)
                continue
            rl = self.fw_rulelists.get(r["list"])
            if not rl:
                out.append(dict(r, action="", missing=True))
                continue
            for x in rl["rules"]:
                x = dict(x, name="%s > %s" % (r["name"], x["name"]))
                if r["status"] == "disabled":
                    x["status"] = "disabled"
                x["schedule"] = x["schedule"] or r["schedule"]
                out.append(x)
        return out

    def fw_expand(self, key, values, seen=()):
        """Conteudo de address-lists/port-lists, inclusive aninhadas."""
        out = []
        for v in values:
            k = (key[:-1], v)
            if k in seen:
                continue
            for sk, sv in self.fw_lists.get(k, []):
                out += self.fw_expand(sk, sv, seen + (k,)) if sk == key else ["%s%s" % ("geo " if sk == "geo" else "", x) for x in sv]
        return out

    def _virtual(self, name, items, raw):
        part = part_of(name)
        ip, port = split_addr_port(kv1(items, "destination", ""))
        profiles = []
        for words, ch in sub(items, "profiles") or []:
            if words:
                profiles.append((full(words[0], part), kv1(ch, "context", "all") if ch else "all"))
        snat = sub(items, "source-address-translation")
        snat_type = kv1(snat, "type", "") if snat else ""
        snat_pool = kv1(snat, "pool", "") if snat else ""
        if not snat_type and kv1(items, "snat"):
            snat_type = kv1(items, "snat")
        if not snat_type and kv1(items, "snatpool"):
            snat_type, snat_pool = "snat", kv1(items, "snatpool")
        pool = kv1(items, "pool")
        self.virtuals[name] = {
            "name": name, "raw": raw, "ip": ip, "port": port, "mask": kv1(items, "mask", ""),
            "protocol": kv1(items, "ip-protocol", ""),
            "pool": full(pool, part) if pool else None,
            "rules": [full(r, part) for r in listed(sub(items, "rules"))],
            "policies": [full(p, part) for p in listed(sub(items, "policies"))],
            "profiles": profiles,
            "persist": [full(p, part) for p in listed(sub(items, "persist"))],
            "fallback_persist": kv1(items, "fallback-persistence", ""),
            "snat": snat_type, "snat_pool": snat_pool,
            "disabled": any(w == ["disabled"] for w, c in items if c is None),
            "description": kv1(items, "description", ""),
            "vlans": listed(sub(items, "vlans")),
            "vlans_mode": "enabled" if any(w == ["vlans-enabled"] for w, c in items) else (
                "disabled" if any(w == ["vlans-disabled"] for w, c in items) else ""),
            "source": kv1(items, "source", ""),
            "fw_enforced": ref(kv1(items, "fw-enforced-policy"), part),
            "fw_staged": ref(kv1(items, "fw-staged-policy"), part),
            "ipi": ref(kv1(items, "ip-intelligence-policy"), part),
            "log_profiles": [full(p, part) for p in listed(sub(items, "security-log-profiles"))],
        }

    def _pool(self, name, items, raw):
        part = part_of(name)
        members = []
        for words, ch in sub(items, "members") or []:
            if not words:
                continue
            mname = words[0]
            node, port = split_addr_port(mname)
            addr = kv1(ch, "address") if ch else None
            if not addr:
                n = self.nodes.get(full(node, part)) or self.nodes.get("/Common/" + node)
                addr = n["address"] if n else node
            state = []
            if ch:
                if kv1(ch, "session", "") == "user-disabled":
                    state.append("desabilitado")
                if kv1(ch, "state", "") == "user-down":
                    state.append("forced offline")
                if kv1(ch, "priority-group"):
                    state.append("prio %s" % kv1(ch, "priority-group"))
            members.append({
                "node": base(node), "addr": addr, "port": port,
                "monitor": monitor_spec(ch)["text"], "state": state, "name": full(mname, part),
            })
        self.pools[name] = {
            "name": name, "raw": raw, "members": members,
            "lb": kv1(items, "load-balancing-mode", "round-robin"),
            "monitor": monitor_spec(items),
            "min_up": kv1(items, "min-active-members", ""),
        }

    def _policy(self, name, items, raw):
        rules = []
        for words, ch in sub(items, "rules") or []:
            if not words or ch is None:
                continue
            conds = []
            for _w, c in sub(ch, "conditions") or []:
                conds.append(" ".join(flat_words(c)))
            actions = []
            for _w, c in sub(ch, "actions") or []:
                actions.append(flat_words(c))
            rules.append({
                "name": words[0], "ordinal": kv1(ch, "ordinal", "0"),
                "conditions": conds, "actions": actions,
                "description": kv1(ch, "description", ""),
            })
        rules.sort(key=lambda r: int(r["ordinal"]) if r["ordinal"].isdigit() else 0)
        self.policies[name] = {
            "name": name, "raw": raw, "rules": rules,
            "strategy": base(kv1(items, "strategy", "first-match")),
            "requires": listed(sub(items, "requires")),
            "controls": listed(sub(items, "controls")),
        }

    def _datagroup(self, name, dgtype, items, raw):
        recs = []
        for words, ch in sub(items, "records") or []:
            if words:
                recs.append((words[0], kv1(ch, "data", "") if ch else ""))
        self.datagroups[name] = {"name": name, "kind": dgtype, "type": kv1(items, "type", ""), "records": recs, "raw": raw}


# ---------------------------------------------------------------------------
# Analise de iRules
# ---------------------------------------------------------------------------

RE_LOCATION = re.compile(r'Location"?\s+(?:"([^"]+)"|\{([^{}]+)\}|((?:\[[^\]]*\]|[^\s"{}])+))', re.I)
RE_CLOSES = re.compile(r'\bConnection"?\s+"?close\b', re.I)
ENDS = ("redirect", "respond", "reject")
CHOOSES = ("pool", "node", "virtual")


def tcl_commands(code, i, end):
    """Comandos de code[i:end]: [(palavras, posicao)]; cada palavra e (texto, inicio do conteudo, se vem entre chaves)."""
    out, words, start = [], [], i
    while i < end:
        c = code[i]
        if c == "\\" and code[i + 1:i + 2] in ("\n", "\r"):
            i += 2
        elif c in "\n;":
            if words:
                out.append((words, start))
                words = []
            i += 1
        elif c.isspace() or c == "}":  # '}' solta: codigo cortado; ignora
            i += 1
        elif c == "#" and not words:
            while i < end and code[i] != "\n":
                i += 2 if code[i] == "\\" else 1
            i = min(i, end)
        else:
            if not words:
                start = i
            if c == "{":
                k = min(_match_brace(code, i, True), end)
                words.append((code[i + 1:k], i + 1, True))
                i = k + 1
                continue
            j, depth, quoted = i + (c == '"'), 0, c == '"'
            while j < end:
                d = code[j]
                if d == "\\":
                    j += 2
                    continue
                if d == "[":
                    depth += 1
                elif d == "]":
                    depth = max(depth - 1, 0)
                elif not depth and (d == '"' if quoted else d in " \t\r\n;"):
                    break
                j += 1
            j = min(j, end)
            words.append((code[i + 1:j] if quoted else code[i:j], i + 1 if quoted else i, False))
            i = j + 1 if quoted else j
    if words:
        out.append((words, start))
    return out


def tcl_tree(code, i, end):
    """Comandos com a estrutura de controle: ('cmd', palavras, pos) ou ('se'|'laco', ramos, tem_else)."""
    tree = []
    for words, pos in tcl_commands(code, i, end):
        inside = lambda w: tcl_tree(code, w[1], w[1] + len(w[0]))
        name = words[0][0]
        if name in ("elseif", "else") and tree and tree[-1][0] == "se":  # 'else' na linha seguinte
            words, name, arms = [("if", 0, False)] + words, "if", tree.pop()[1]
            k = 1
        else:
            arms, k = [], 0
        if name == "if":
            has_else, before = False, [a[2] for a in arms]
            while k < len(words):
                w = words[k][0]
                if w in ("if", "elseif") and k + 1 < len(words):
                    cond = " ".join(words[k + 1][0].split())
                    k += 2
                    if k < len(words) and words[k][0] == "then":
                        k += 1
                    raw = "%s { %s }" % ("elseif" if before else "if", cond)
                    say = ("senao, se " if before else "") + say_cond(cond)
                elif w == "else" or words[k][2]:
                    k, has_else, raw, cond = k + (w == "else"), True, "else", ""
                    say = "senao (nao casou: %s)" % "; ".join(say_cond(b) for b in before)
                else:
                    break
                if k >= len(words):
                    break
                arms.append((raw, say, cond, inside(words[k])))
                before.append(cond)
                k += 1
            tree.append(("se", arms, has_else))
        elif name == "switch" and len(words) > 2:
            k, glob = 1, False
            while k < len(words) and words[k][0].startswith("-"):
                glob = glob or words[k][0] in ("-glob", "-regexp")
                k += 1
                if words[k - 1][0] == "--":
                    break
            if k + 1 >= len(words):
                continue
            what, cases = words[k][0], words[k + 1:]
            if len(cases) == 1:
                w = cases[0]
                cases = [x for ws, _p in tcl_commands(code, w[1], w[1] + len(w[0])) for x in ws]
            arms, pats = [], []
            for pat, body in zip(cases[::2], cases[1::2]):
                pats.append(pat[0])
                if body[0] == "-" and not body[2]:
                    continue
                other = "default" in pats
                arms.append(("switch %s = %s" % (what, "(default)" if other else " | ".join(pats)),
                             "%s = nenhum dos outros casos" % say_cond(what) if other else
                             "%s %s %s" % (say_cond(what), "casa com" if glob else "=", " ou ".join(pats)), what, inside(body)))
                pats = []
            tree.append(("se", arms, any(a[0].endswith("(default)") for a in arms)))
        elif name in ("while", "foreach", "for") and len(words) > 2:
            tree.append(("laco", [("", "", "", inside(words[-1]))], False))
        elif name in ("catch", "after", "eval") and any(w[2] for w in words[1:]):
            tree.append(("laco" if name == "after" else "grupo", [("", "", "", inside(next(w for w in words[1:] if w[2])))], name != "after"))
        else:
            tree.append(("cmd", words, pos))
    return tree


SAY = [(re.compile(rx), txt) for rx, txt in (
    (r"\[\s*string\s+(?:tolower|toupper|trim)\s+(\[[^\[\]]*\])\s*\]", r"\1"),
    (r"\[\s*HTTP::(path|uri|host|method|status|query)(?:\s+-normalized)?\s*\]", r"\1"),
    (r"\[\s*HTTP::header(?:\s+value)?\s+\"?([\w-]+)\"?\s*\]", r"cabecalho \1"),
    (r"\[\s*HTTP::cookie(?:\s+value)?\s+\"?([\w.-]+)\"?\s*\]", r"cookie \1"),
    (r"\[\s*IP::(?:client|remote)_addr\s*\]", "IP de origem"),
    (r"\[\s*class\s+match\s+(?:--\s+)?(.+?)\s+(?:equals|eq)\s+([^\s\]]+)\s*\]", r"\1 na lista \2"),
    (r"\s*(?<![=!<>])==\s*|\s+(?:eq|equals)\s+", " = "), (r"\s+ne\s+", " != "),
    (r"\s+contains\b\s*", " contem "), (r"\s+starts_with\b\s*", " comeca com "), (r"\s+ends_with\b\s*", " termina com "),
    (r"\s+(?:matches_glob|matches_regex|matches)\s+", " casa com "),
    (r"\s*(?:&&|\s(?:and)\s)\s*", " E "), (r"\s*(?:\|\||\s(?:or)\s)\s*", " OU "), (r"(?:^|(?<=[\s(]))not\s+|!\s*(?=[\[(])", "NAO "),
    (r"\"([^\"\s]+)\"", r"\1"),
)]


def say_cond(cond):
    """Condicao da iRule em texto curto; o que nao for reconhecido fica como esta no codigo."""
    for rx, txt in SAY:
        cond = rx.sub(txt, cond)
    return " ".join(cond.split())


def stream_pairs(expr):
    """'@a@b@ @c@d@' -> [(a, b), (c, d)]; o primeiro caractere e o delimitador."""
    out, s = [], expr.strip()
    while s:
        parts = s[1:].split(s[0], 2)
        if len(parts) < 3:
            break
        out.append((parts[0], parts[1]))
        s = parts[2].strip()
    return out


def tcl_action(words, text):
    """Comando -> (tipo, alvo, membro). Tipos sem destino comecam com '-' e so descrevem o que a iRule faz."""
    name, args = words[0][0], [w[0].strip() for w in words[1:]]
    rest = " ".join(args)
    if name == "LB::reselect" and args:
        name, args = args[0], args[1:]
    if name == "pool" and args:
        member = args[2] + (":" + args[3] if len(args) > 3 else "") if len(args) > 2 and args[1] == "member" else ""
        return "pool", args[0], member
    if name == "node" and args:
        return "node", args[0] + (":" + args[1] if len(args) > 1 else ""), ""
    if name == "virtual" and args and args[0] != "name":
        return "virtual", args[0], ""
    if name == "HTTP::redirect":
        return "redirect", rest, ""
    if name == "HTTP::respond" and args:
        loc = RE_LOCATION.search(text)
        return "respond", args[0] + (" -> " + next(g for g in loc.groups() if g) if loc else ""), ""
    if name in ("reject", "drop", "discard"):
        return "reject", name, ""
    if name == "ASM::enable":
        return "waf", args[0] if args else "", ""
    if name == "ASM::disable":
        return "waf-off", "", ""
    if name in ("HTTP::path", "HTTP::uri", "HTTP::query", "HTTP::host", "HTTP::method") and args and not args[0].startswith("-"):
        return "rewrite", "%s -> %s" % (name[6:], rest), ""
    if name in ("HTTP::header", "HTTP::cookie") and args and args[0] in ("replace", "insert", "remove"):
        what = "%s %s" % ("cabecalho" if name[6:] == "header" else "cookie", args[1] if len(args) > 1 else "")
        if args[0] == "remove":
            return "rewrite", "remove " + what, ""
        return "rewrite", "%s%s -> %s" % ("" if args[0] == "replace" else "insere ", what, " ".join(args[2:]) or '""'), ""
    if name == "STREAM::expression" and args:
        pairs = stream_pairs(args[0])
        return "rewrite", "troca no conteudo:\n" + ("\n".join("%s -> %s" % (a, b or '""') for a, b in pairs) or args[0]), ""
    if name == "STREAM::enable":
        return "rewrite", "liga o stream", ""
    if name == "event" and args and args[-1] == "disable" or name == "event" and args[:2] == ["disable", "all"]:
        return "-evento", "all" if "all" in args else (args[0] if len(args) > 1 else ""), ""
    what = {"set": "grava variaveis", "incr": "grava variaveis", "append": "grava variaveis", "lappend": "grava variaveis",
            "table": "usa a tabela de sessao (table)", "log": "registra log", "HSL::send": "registra log", "persist": "define persistencia",
            "snat": "define SNAT", "snatpool": "define SNAT", "STREAM::disable": "desliga o stream", "return": "", "event": "",
            "HTTP::collect": "coleta o corpo da mensagem", "HTTP::release": "libera o corpo coletado", "HTTP::close": "fecha a conexao",
            "TCP::close": "fecha a conexao", "call": "chama o proc " + (args[0] if args else ""),
            "binary": "interpreta dados binarios", "SSL::extensions": "le extensoes do TLS",
            "COMPRESS::disable": "desliga a compressao", "HTTP::disable": "desliga o perfil HTTP",
            "SSL::disable": "desliga o TLS " + rest}.get(name, "executa " + name)
    return "-faz", what, ""


def irule_blocks(code):
    """Blocos 'when' da iRule: evento, priority (padrao 500), linhas, arvore de comandos e acoes com suas condicoes."""
    out, prio = [], 500
    line = lambda pos: code.count("\n", 0, pos) + 1

    def walk(tree, conds, path, block):
        for n, item in enumerate(tree):
            if item[0] != "cmd":
                for a, (raw, say, _c, inner) in enumerate(item[1]):
                    walk(inner, conds + [(raw, say)] if raw else conds, path + (n, a), block)
                continue
            words, pos = item[1], item[2]
            last = words[-1]
            text = code[pos:last[1] + len(last[0]) + 1].strip()
            kind, target, member = tcl_action(words, text)
            block["acts"].append({
                "kind": kind, "target": " ".join(target.split(" ")) if kind != "rewrite" else target, "member": member,
                "event": block["event"], "line": line(pos), "text": text, "path": path,
                "cond": " E ".join(c[0] for c in conds), "say": " E ".join(c[1] for c in conds),
                "closes": words[0][0] in ("TCP::close", "HTTP::close", "reject", "drop", "discard")
                or words[0][0] == "HTTP::respond" and bool(RE_CLOSES.search(text))})

    for words, pos in tcl_commands(code, 0, len(code)):
        names = [w[0] for w in words]
        if names[0] == "priority" and len(names) > 1 and names[1].isdigit():
            prio = int(names[1])  # fora dos blocos, vale para os eventos seguintes
        elif names[0] == "when" and len(names) > 2 and words[-1][2]:
            own = names.index("priority") + 1 if "priority" in names else 0
            body = words[-1]
            block = {"event": names[1], "priority": int(names[own]) if own and names[own].isdigit() else prio,
                     "first": line(pos), "last": line(body[1] + len(body[0])), "acts": [],
                     "tree": tcl_tree(code, body[1], body[1] + len(body[0]))}
            walk(block["tree"], [], (), block)
            # expressao e liga/desliga do stream na mesma condicao formam um passo so
            exprs = {a["path"]: a for a in block["acts"] if a["target"].startswith("troca no conteudo")}
            for a in [a for a in block["acts"] if a["target"] == "liga o stream" and a["path"] in exprs]:
                block["acts"].remove(a)
                exprs[a["path"]]["target"] += "\n(stream ligado aqui)"
            block["stops"] = [a for a in block["acts"] if a["kind"] == "-evento"]
            out.append(block)
    return out


def analyze_irule(code):
    """Destinos e reescritas encontrados, com evento e condicao."""
    return [a for b in irule_blocks(code) for a in b["acts"] if a["kind"][0] != "-"]


def describe(block):
    """O que faz um bloco sem destino de trafego."""
    acts = [a for a in block["acts"] if a["kind"] == "-faz" and a["target"]]
    out = list(dict.fromkeys(a["target"] for a in acts))
    if any(a["target"] == "grava variaveis" for a in acts):
        names = dict.fromkeys(a["text"].split()[1] for a in acts if a["target"] == "grava variaveis" and len(a["text"].split()) > 1)
        i = out.index("grava variaveis")
        out[i] = "%sgrava variaveis: %s" % ("so " if len(out) == 1 else "", ", ".join(list(names)[:4]) + (" +%d" % (len(names) - 4) if len(names) > 4 else ""))
    if len(out) > 4:
        out = out[:4] + ["+%d acoes" % (len(out) - 4)]
    return "; ".join(out) or ("so desabilita eventos" if block["stops"] else "nao executa nada")


def covers(tree, kinds):
    """(todos os caminhos executam uma acao de kinds, algum caminho sai antes com 'return')."""
    leaves = False
    for item in tree:
        if item[0] == "cmd":
            if tcl_action(item[1], "")[0] in kinds:
                return not leaves, leaves
            if item[1][0][0] == "return":
                return False, True
            continue
        arms = [covers(a[3], kinds) for a in item[1]]
        if item[0] == "laco":
            leaves = leaves or any(lv for _c, lv in arms)
            continue
        leaves = leaves or any(lv for _c, lv in arms)
        if arms and item[2] and all(c for c, _l in arms):
            return not leaves, leaves
    return False, leaves


# Posicao de cada evento no processamento de uma conexao. AFM, WAF e escolha do pool
# entram entre os eventos (AFM_RANK, WAF_RANK, POOL_RANK).
EVENT_RANK = {
    "FLOW_INIT": 10, "CLIENT_ACCEPTED": 30, "CLIENT_DATA": 32,
    "CLIENTSSL_CLIENTHELLO": 40, "CLIENTSSL_SERVERHELLO_SEND": 42, "CLIENTSSL_CLIENTCERT": 44,
    "CLIENTSSL_HANDSHAKE": 46, "CLIENTSSL_DATA": 48,
    "HTTP_REQUEST": 50, "DNS_REQUEST": 50, "HTTP_REQUEST_DATA": 52,
    "ASM_REQUEST_VIOLATION": 61, "ASM_REQUEST_DONE": 62, "ASM_REQUEST_BLOCKING": 63,
    "LB_SELECTED": 72, "LB_QUEUED": 73, "LB_FAILED": 74, "SERVER_INIT": 75, "SERVER_CONNECTED": 76,
    "SERVERSSL_CLIENTHELLO_SEND": 77, "SERVERSSL_SERVERHELLO": 78, "SERVERSSL_SERVERCERT": 79, "SERVERSSL_HANDSHAKE": 80,
    "HTTP_REQUEST_SEND": 82, "HTTP_REQUEST_RELEASE": 84, "SERVER_DATA": 86, "HTTP_RESPONSE_CONTINUE": 88,
    "HTTP_RESPONSE": 90, "DNS_RESPONSE": 90, "HTTP_RESPONSE_DATA": 92, "ASM_RESPONSE_VIOLATION": 93,
    "HTTP_RESPONSE_RELEASE": 94, "SERVER_CLOSED": 96, "CLIENT_CLOSED": 98,
}
AFM_RANK, WAF_RANK, POOL_RANK, UNKNOWN_RANK = 20, 60, 70, 99


def policy_event(rule):
    """Evento em que a regra da LTM policy e avaliada."""
    words = " ".join(rule["conditions"] + [" ".join(a) for a in rule["actions"]]).split()
    if "client-accepted" in words:
        return "CLIENT_ACCEPTED"
    if "ssl-client-hello" in words:
        return "CLIENTSSL_CLIENTHELLO"
    return "HTTP_RESPONSE" if "response" in words or "http-status" in words else "HTTP_REQUEST"


def policy_action(words):
    def after(k):
        if k in words:
            i = words.index(k)
            return words[i + 1] if i + 1 < len(words) else ""
        return ""
    if "asm" in words:
        if "enable" in words and "policy" in words:
            return "waf", after("policy")
        if "disable" in words:
            return "waf-off", ""
    if "forward" in words:
        for k in ("pool", "node", "virtual"):
            if k in words:
                return k, after(k)
        if "reset" in words:
            return "reject", "reset"
    if "http-reply" in words and "redirect" in words:
        return "redirect", after("location")
    if "shutdown" in words or ("tcp" in words and "reset" in words):
        return "reject", "reset"
    return "other", " ".join(words)


# ---------------------------------------------------------------------------
# NAT de entrada (firewalls de qualquer fabricante) e DNS
# ---------------------------------------------------------------------------
# Toda regra de NAT de entrada vira o mesmo formato, independente do fabricante:
#   {"device", "name", "extip", "extport", "mappedip", "mappedport",
#    "portforward", "protocol", "extintf", "comment", "realservers"}
# Para suportar outro fabricante: escreva parse_<x>(text) -> [nat_rule(...)],
# registre em NAT_PARSERS e, se quiser deteccao automatica, em NAT_DETECT.


def norm_port(p):
    p = str(p or "").strip()
    if p in ("", "any", "0", "*"):
        return ""
    return port_num(p)


def nat_rule(device, name, extip="", extport="", mappedip="", mappedport="", protocol="tcp",
             extintf="", comment="", realservers=None):
    extport, mappedport = norm_port(extport), norm_port(mappedport)
    clean = lambda ip: re.sub(r"/32$", "", (ip or "").strip())
    return {"device": device, "name": name, "extip": clean(extip), "extport": extport,
            "mappedip": clean(mappedip), "mappedport": mappedport or extport,
            "portforward": bool(extport or mappedport), "protocol": protocol or "tcp",
            "extintf": extintf, "comment": comment, "realservers": realservers or []}


def parse_fortigate(text):
    """'config firewall vip' de um backup do FortiGate."""
    out, inside, depth, cur = [], False, 0, None
    for raw in text.splitlines():
        s = raw.strip()
        if not inside:
            if s == "config firewall vip":
                inside, depth = True, 1
            continue
        if s.startswith("config "):
            depth += 1
            continue
        if s == "end":
            depth -= 1
            if depth == 0:
                inside = False
            continue
        if depth > 1:
            m = re.match(r"set ip\s+(\S+)", s)
            if m and cur is not None:
                cur["realservers"].append(m.group(1).strip('"'))
            continue
        if s.startswith("edit "):
            cur = {"name": s[5:].strip().strip('"'), "extip": "", "mappedip": "", "extport": "",
                   "mappedport": "", "portforward": False, "protocol": "tcp", "extintf": "",
                   "comment": "", "realservers": []}
        elif s == "next":
            if cur:
                pf = cur["portforward"]
                out.append(nat_rule("FortiGate", cur["name"], cur["extip"], cur["extport"] if pf else "",
                                    cur["mappedip"], cur["mappedport"] if pf else "", cur["protocol"],
                                    cur["extintf"], cur["comment"], cur["realservers"]))
            cur = None
        elif s.startswith("set ") and cur is not None:
            parts = s.split(None, 2)
            key, val = parts[1], (parts[2] if len(parts) > 2 else "")
            first = next((a or b for a, b in re.findall(r'"([^"]*)"|(\S+)', val)), "")
            if key == "portforward":
                cur["portforward"] = first == "enable"
            elif key in cur:
                cur[key] = first
    return out


def _pan_tokens(line):
    toks = []
    for m in re.finditer(r'"([^"]*)"|\[([^\]]*)\]|(\S+)', line):
        if m.group(1) is not None:
            toks.append(m.group(1))
        elif m.group(2) is not None:
            toks.append(m.group(2).split())
        else:
            toks.append(m.group(3))
    return toks


def _after(seq, key):
    for j in range(len(seq) - 1):
        if seq[j] == key:
            return seq[j + 1]
    return None


def parse_paloalto(text):
    """PAN-OS / Panorama em formato 'set' (set cli config-output-format set; show)."""
    addrs, svcs, rules, order = {}, {"service-http": "80", "service-https": "443", "any": ""}, {}, []
    for raw in text.splitlines():
        s = raw.strip()
        if not s.startswith("set "):
            continue
        t = _pan_tokens(s)
        for i in range(1, len(t) - 2):
            if t[i] == "rules" and t[i - 1] == "nat" and isinstance(t[i - 2], str) and t[i - 2].endswith("rulebase"):
                name, rest = t[i + 1], t[i + 2:]
                if name not in rules:
                    rules[name] = {}
                    order.append(name)
                r = rules[name]
                for key in ("destination", "service", "source", "to", "from", "description"):
                    v = _after(rest, key)
                    if v is not None:
                        r[key] = v
                for ctx in ("destination-translation", "dynamic-destination-translation"):
                    if ctx in rest:
                        sub_ = rest[rest.index(ctx):]
                        for key in ("translated-address", "translated-port"):
                            v = _after(sub_, key)
                            if v is not None:
                                r[key] = v
                if "source-translation" in rest:
                    sub_ = rest[rest.index("source-translation"):]
                    v = _after(sub_, "translated-address")
                    if v is not None:
                        r["src-translated"] = v
                    if _after(sub_, "bi-directional") == "yes":
                        r["bidir"] = True
                if _after(rest, "disabled") == "yes":
                    r["disabled"] = True
                break
            if t[i] == "address" and isinstance(t[i + 1], str) and i + 3 < len(t) and t[i + 2] in ("ip-netmask", "ip-range"):
                addrs[t[i + 1]] = t[i + 3] if isinstance(t[i + 3], str) else ""
                break
            if t[i] == "service" and isinstance(t[i + 1], str) and i + 2 < len(t) and t[i + 2] == "protocol":
                port = _after(t[i:], "port")
                if isinstance(port, str):
                    svcs[t[i + 1]] = port
                break

    def addr(v):
        if isinstance(v, list):
            v = v[0] if v else ""
        return addrs.get(v, v) or ""

    out = []
    for name in order:
        r = rules[name]
        if r.get("disabled"):
            continue
        svc = r.get("service", "any")
        svc = svc[0] if isinstance(svc, list) and svc else svc
        port = svcs.get(svc, svc if str(svc).isdigit() else "")
        zone = r.get("from", "")
        zone = ",".join(zone) if isinstance(zone, list) else zone
        if r.get("translated-address"):
            ext = addr(r.get("destination", ""))
            if ext and ext != "any":
                out.append(nat_rule("Palo Alto", name, ext, port, addr(r["translated-address"]),
                                    r.get("translated-port", "") or port, extintf=zone,
                                    comment=r.get("description", "")))
        elif r.get("bidir") and r.get("src-translated"):
            out.append(nat_rule("Palo Alto", name, addr(r["src-translated"]), "", addr(r.get("source", "")), "",
                                extintf=zone, comment="static-ip bidirecional"))
    return out


def parse_asa(text):
    """Cisco ASA / FTD (LINA): object NAT, twice NAT e 'static' legado (pre-8.3)."""
    objs, svcs, raw_nats = {}, {}, []
    cur, kind = None, None
    for line in text.splitlines():
        if not line.strip() or line.startswith("!"):
            cur = None
            continue
        s = line.strip()
        if not line[0].isspace():
            cur, kind = None, None
            m = re.match(r"object network (\S+)", s)
            if m:
                cur, kind = m.group(1), "net"
                continue
            m = re.match(r"object service (\S+)", s)
            if m:
                cur, kind = m.group(1), "svc"
                continue
            m = re.match(r"nat \(([^,]+),([^)]+)\)\s+(?:\d+\s+|after-auto\s+)?source static (\S+) (\S+)(.*)", s)
            if m:
                svc = re.search(r"service (\S+) (\S+)", m.group(5))
                raw_nats.append(("twice", m.group(2), m.group(3), m.group(4),
                                 svc.group(1) if svc else None, svc.group(2) if svc else None, None))
                continue
            m = re.match(r"static \(([^,]+),([^)]+)\)\s+(tcp|udp)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)", s)
            if m:
                raw_nats.append(("legacy", m.group(2), m.group(6), m.group(4), m.group(7), m.group(5), m.group(3)))
                continue
            m = re.match(r"static \(([^,]+),([^)]+)\)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", s)
            if m:
                raw_nats.append(("legacy", m.group(2), m.group(4), m.group(3), None, None, None))
            continue
        if kind == "net":
            m = re.match(r"host (\S+)", s)
            if m:
                objs[cur] = m.group(1)
            m = re.match(r"subnet (\S+) (\S+)", s)
            if m:
                objs[cur] = "%s %s" % (m.group(1), m.group(2))
            m = re.match(r"range (\S+) (\S+)", s)
            if m:
                objs[cur] = "%s-%s" % (m.group(1), m.group(2))
            m = re.match(r"nat \(([^,]+),([^)]+)\) static (\S+)(?: service (tcp|udp) (\S+) (\S+))?", s)
            if m:
                raw_nats.append(("object", m.group(2), cur, m.group(3), m.group(5), m.group(6), m.group(4)))
        elif kind == "svc":
            m = re.search(r"(?:source|destination) eq (\S+)", s)
            if m:
                svcs[cur] = m.group(1)

    out = []
    for i, (typ, outif, real, mapped, rport, mport, proto) in enumerate(raw_nats):
        real_ip, ext_ip = objs.get(real, real), objs.get(mapped, mapped)
        if typ == "twice":
            rport, mport = svcs.get(rport, ""), svcs.get(mport, "")
        if ext_ip == "interface":
            ext_ip = "interface " + outif
        name = real if typ != "legacy" else "static-%d" % (i + 1)
        out.append(nat_rule("Cisco ASA", name, ext_ip, mport or "", real_ip, rport or "", proto or "tcp",
                            extintf=outif, comment="%s NAT" % typ))
    return out


def parse_nat_csv(text):
    """CSV generico: nome, ip_publico, porta_publica, ip_interno, porta_interna[, dispositivo]."""
    aliases = {
        "name": ("name", "nome", "vip", "regra", "rule"),
        "extip": ("extip", "ip_publico", "ip publico", "public_ip", "ip_externo", "externo"),
        "extport": ("extport", "porta_publica", "porta publica", "public_port", "porta_externa"),
        "mappedip": ("mappedip", "ip_interno", "ip interno", "internal_ip", "ip_destino"),
        "mappedport": ("mappedport", "porta_interna", "porta interna", "internal_port", "porta_destino"),
        "device": ("device", "dispositivo", "firewall", "equipamento"),
    }
    lines = text.lstrip("﻿")
    dialect = csv.Sniffer().sniff(lines[:2048], delimiters=",;\t") if lines.strip() else csv.excel
    out = []
    for n, row in enumerate(csv.DictReader(lines.splitlines(), dialect=dialect), 1):
        low = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
        get = lambda key: next((low[a] for a in aliases[key] if low.get(a)), "")
        if get("mappedip") or get("extip"):
            out.append(nat_rule(get("device") or "NAT", get("name") or "regra-%d" % n, get("extip"),
                                get("extport"), get("mappedip"), get("mappedport")))
    return out


NAT_PARSERS = {"fortigate": parse_fortigate, "paloalto": parse_paloalto, "asa": parse_asa, "csv": parse_nat_csv}
NAT_DETECT = [
    ("fortigate", lambda t: re.search(r"^\s*config firewall vip\b", t, re.M)),
    ("paloalto", lambda t: re.search(r"\brulebase nat rules\b", t)),
    ("asa", lambda t: re.search(r"^(object network |nat \(|static \()", t, re.M)),
]


def load_nat(spec):
    """'arquivo' (tipo detectado) ou 'tipo:arquivo' (fortigate, paloalto, asa, csv)."""
    kind, path = None, spec
    if ":" in spec and spec.split(":", 1)[0].lower() in NAT_PARSERS:
        kind, path = spec.split(":", 1)
        kind = kind.lower()
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    if not kind:
        if path.lower().endswith((".csv", ".tsv")):
            kind = "csv"
        else:
            kind = next((k for k, test in NAT_DETECT if test(text)), None)
    if not kind:
        sys.exit("nao reconheci o formato de %s. Use tipo:arquivo (%s) ou um CSV generico."
                 % (path, ", ".join(NAT_PARSERS)))
    rules = NAT_PARSERS[kind](text)
    print("%s: %d regra(s) de NAT de entrada (%s)" % (path, len(rules), kind))
    return rules


def load_fqdn_csv(path):
    recs = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        sample = fh.read(2048)
        fh.seek(0)
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t") if sample else csv.excel
        for row in csv.reader(fh, dialect=dialect):
            if len(row) < 2 or not row[0].strip():
                continue
            name, val = row[0].strip().rstrip(".").lower(), row[1].strip().rstrip(".")
            if name in ("fqdn", "nome", "name", "host"):
                continue
            recs.append((name, "A" if is_ip(val) else "CNAME", val.lower() if not is_ip(val) else val))
    return recs


def parse_zone(text, origin=None):
    recs, cur_origin, last = [], (origin or "").rstrip(".").lower(), None

    def qualify(n):
        n = n.lower()
        if n == "@":
            return cur_origin
        if n.endswith("."):
            return n[:-1]
        return "%s.%s" % (n, cur_origin) if cur_origin else n

    for raw in text.splitlines():
        line = raw.split(";", 1)[0].rstrip()
        if not line.strip():
            continue
        if line.upper().startswith("$ORIGIN"):
            cur_origin = line.split()[1].rstrip(".").lower()
            continue
        if line.startswith("$"):
            continue
        toks = line.split()
        if line[0] in " \t":
            name = last
        else:
            name = toks.pop(0)
            last = name
        while toks and (toks[0].isdigit() or toks[0].upper() in ("IN", "CH", "HS")
                        or re.match(r"^\d+[smhdw]$", toks[0], re.I)):
            toks.pop(0)
        if len(toks) < 2 or name is None:
            continue
        rtype, val = toks[0].upper(), toks[1]
        if rtype in ("A", "AAAA"):
            recs.append((qualify(name), "A", val))
        elif rtype == "CNAME":
            recs.append((qualify(name), "CNAME", qualify(val)))
    return recs


def resolve_fqdns(recs):
    """Retorna {fqdn: {'ips': set, 'cname': str|None, 'external': bool}}"""
    table = {}
    for name, rtype, val in recs:
        table.setdefault(name, []).append((rtype, val))

    def ips(name, depth=0):
        if depth > 8:
            return set(), None
        out, ext = set(), None
        for rtype, val in table.get(name, []):
            if rtype == "A":
                out.add(val)
            else:
                sub_ips, sub_ext = ips(val, depth + 1)
                out |= sub_ips
                if not sub_ips and val not in table:
                    ext = val
                ext = ext or sub_ext
        return out, ext

    result = {}
    for name in table:
        found, ext = ips(name)
        cname = next((v for t, v in table[name] if t == "CNAME"), None)
        result[name] = {"ips": found, "cname": cname, "external": ext}
    return result


# ---------------------------------------------------------------------------
# Segredos (sempre mascarados) e anonimizacao (--anonimizar)
# ---------------------------------------------------------------------------

SECRET_NAME = (r"(?:passw(?:or)?d|passphrase|passwd|pwd|senha|segredo|secret|token|bearer|credential|community|"
               r"(?:api|private|shared|auth|encryption|access|secret|hmac|aes|crypto)[-_]?key)[\w-]*")
_LIT = r'(\\?"(?:\\.|[^"\\\n])*"|[^\s"\'{}\[\]$;&<>]+)'
SECRET_RES = [re.compile(rx, re.I | re.M) for rx in (
    # chave de configuracao no inicio da linha, 'set nome valor', 'insert nome valor'
    r'((?:^[ \t]*|\bset[ \t]+|\bappend[ \t]+|\{[ \t]*|\binsert[ \t]+|\breplace[ \t]+|\bname[ \t]+)"?(?:static::|::)?[\w-]*?'
    + SECRET_NAME + r'"?[ \t]+(?:value[ \t]+)?)' + _LIT,
    # nome=valor, nome: valor
    r'(' + SECRET_NAME + r'\\?["\'\])}]*[ \t]*(?<![:=])[:=](?![:=])[ \t]*)' + _LIT,
    # comparacao com texto fixo
    r'(' + SECRET_NAME + r'["\])}]*[ \t]*(?:eq|ne|equals|contains|starts_with|==|!=)[ \t]*)("(?:\\.|[^"\\\n])*")',
    r'(\bset[ \t]+\S*key\w*[ \t]+)("(?:\\.|[^"\\\n]){8,}"|[^\s"{}\[\]$;]{8,})',
    r'(\b(?:AES::(?:encrypt|decrypt)|b64encode)[ \t]+|-(?:key|iv)[ \t]+)("(?:\\.|[^"\\\n])*"|[^\s"{}\[\]$;-][^\s"{}\[\]$;]*)',
    r'(\b(?:basic|bearer|digest)[ \t]+(?!auth|realm))([\w+/=.~-]{6,})',
)]
SECRET_RAW = [(re.compile(rx, re.M), txt) for rx, txt in (
    (r"(://[^\s/:@\"]+:)(?!\d{1,5}@)[^\s/@\"$\[]+(?=@)", r"\1***"),
    (r"\$M\$[^\s\"]+|\$[0-9a-z]{1,2}\$[^\s\"]{8,}", "***"),
    (r"\beyJ[\w-]{8,}\.[\w.-]+|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\b[0-9a-fA-F]{32,}\b", "***"),
    (r"(?<![\w/+.-])(?=[A-Za-z+/]*\d)(?=[A-Z0-9+/]*[a-z])(?=[a-z0-9+/]*[A-Z])[A-Za-z0-9+][A-Za-z0-9+/]{39,}={0,2}(?![\w.-])", "***"),
)]
NOT_SECRET = re.compile(r"(?:none|enabled?|disabled?|yes|no|true|false|\d{1,3}|\*{3}|[<>=!&|]+)$", re.I)


def mask_secrets(text):
    """Troca senhas, chaves, tokens e passphrases por ***, sem mudar linhas nem chaves do arquivo."""
    text = re.sub(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----)(.*?)(-----END [A-Z ]*PRIVATE KEY-----|\Z)",
                  lambda m: m.group(1) + "***" + "\n" * m.group(2).count("\n") + m.group(3), text, flags=re.S)

    def hide(m):
        name, val = m.group(1), m.group(2)
        bare = val.replace('\\"', "").strip('"')
        if not bare or bare[0] in "$[" or NOT_SECRET.match(bare) or (bare[0] == "/" and re.search(r"key\W*$", name, re.I)):
            return m.group(0)
        q = val[:2] if val.startswith('\\"') else '"' if val[0] == '"' else ""
        return name + q + "***" + "".join(c for c in bare if c in "{}") + q
    for rx in SECRET_RES:
        text = rx.sub(hide, text)
    for rx, txt in SECRET_RAW:
        text = rx.sub(txt, text)
    return text


# Palavras tecnicas que a anonimizacao mantem. Todo o resto e trocado: na duvida, esconde.
KEEP_WORDS = set("""
accept accepted access acl action actions active add addr address addresses admin after agent align alive all allow alternate always and answer any
api app append application apply array asc asm async attack auth authorization auto automap autopopulate availability available avr awaf
back backup bad base basic begin bigip binary blacklist block blocked blocking body bool bot break br browser buffer bypass byte bytes
cache call case cat catch categories category cert certificate certs chain challenge change char charset check chunked cipher ciphers class clean clear
client clientssl clienthello close cluster cm code collect collected com command common comp compress compression con cond condition conditions conf config
connect connection connections content context continue control controls cookie copy count cp create creation criteria crl crt css csv current custom
data database datagram datagroup date day days db debug decisively decode decrypt decr default defaults define definition defense delete deny des description
dest destination detach detect dev dg digest dir direct disable disabled discard discover dns do domain done dont dos down drop dst dtls dynamic
each echo edit else elseif empty enable enabled encode encoding encrypt encryption end ends enforced enforcement enforcementmode ends entry eq equal equals err error errors etag eval event events
exclude execute exists exit expect expected expiration expire expires expr expression ext extension external
facility fail failed failover fallback false fast fastl fastest fasthttp fcp feature field file files filter fin final find findclass findstr first flag flg flow flush folder for force forced
foreach format forward forwarded forwarding found fqdn fragments from front frontend ftp full fullpath fw
gateway general geo get getfield gif global gmt go group groups gtm gzip half handler handshake has hash head header headers health hello high hit hold home hop host hostname hosts hour hours
hml homolog hsl html http httponly https httpcompression httpclass
icmp icon id idle idx if ignore image images img in inactive inband incr index info inherit inherited init initial inline input insert inspect instance int integer intelligence interface interfaces internal interno interval invalid ip iprep irule irules is item items
java javascript join js json just keep key keys kill
label language last lappend latest layer lb ldap ldaps least length level lib limit limits line lindex linux list listen listener llength load local localhost location lock log logging login logout loop low lower lowest lws lsearch lrange lreplace lsort
mac main maintenance manager manual mask match matched matches matchclass max maximum media member members message metadata method methods mgmt min minimum minute minutes missing mode modified module monitor monitors month move ms mssql mysql multi multipart
name names native ne net network never new next no node nodes none normal normalized not notify now null number
object of off offline ok old on one oneconnect only open operator option options or order ordinal origin original other out output override
packet page parent parse partition pass passive password path paths payload pem pending percent performance permanent persist persistence ping plain plugin png policies policy pool pools port portal ports post pre preserve primary priority private proc process prod producao product profile profiles protection proto protocol provision proxy public pull push put
query queue queued quit range rate ratio raw rd read real realm realservers reason receive recommended record records recursive recv redir redirect ref refresh regex regexp region register regsub reject rejects release reload remote remove renegotiation replace request requests require required requires reselect reset resource respond response responses result retry return reuse reverse robin role root rotate round route router rows row rsa rst rtsp rule rules running
safe same san scan schedule scheme script scripts sec second seconds secondary secret secure security select selected self selective send sent seq serial server servers serverhello servername serverssl service services session sessions set severity sha shared shutdown signature sigs simple single sip size skip slow small smtp snat snatpool sni snmp socket sort source spdy sql src ssh ssl staged standard start started starts state static station statistics stats status step stop storage store stream strict string strings strip strategy strlen sub subject submit subnet substr success suffix summary switch sync syn sys syslog system
table tables tag tcl tcp tcplen telnet temp template test teste text then throttle time timeout timer times timestamp timing title tls tlsv tm tmm tmsh to token tolower top total toupper trace traffic transfer translate translation transparent trim trimleft trimright true trunk trust trusted try ttl type types udp unavailable unchecked undefined uncompressed unique unit unknown unset until up update upload upper uri url urls use used user users usr utf
valid validate value values var variable vary vlan vlans version via vip violation virtual virtuals vs waf wait warn warning web webacceleration websecurity webcache websocket when while white whitelist wildcard window with without work worker write ws www
xff xhtml xml year yes zero zone zones
br net org gov edu jus mil leg mp local lan corp intranet example
pl flg cn ou dc st tcpdump ecdhe ecdsa dhe aes gcm cbc rc md sslv ciphersuites
common-name f v x y z a l
fifo observed predictive dynamic-ratio sessions mptcp mobile progressive wan optimized optimize caching stronger dsr rn nr crlf
mozilla chrome safari firefox edge msie windows android iphone
max-age nosniff sameorigin origin allow-from referrer hsts includesubdomains preload samesite lax
clientside serverside contains balancing best bi bidir directional big checksum comment compatible device devices explicit firewall insecure
internet legacy lists nat netmask objects reply revision rewrite settings sig svc target targets translated verification acceleration iso master
tmp len the this random aggregated side at chars allowed dscp ttl mss nagle keepalive linger closing syncookie hw offload vary ciphergroup
bandwidth arp floating management failover trust network gerencia responder stapling ocsp crldp tmsh cli guid uuid hex oct dec regsub scan cookies hdr req resp ctx idx cnt ret res buf
pop imap imaps pops rdp alt
tmos ltm apm afm asa vdom fortigate paloalto pan os panos static twice arquivo equipamento qkview tar gz bash log local
sem com para por quando se nao ou de do da dos das em um uma e o os as que
""".replace("-", " ").split())
KEEP_WORDS |= {w.lower() for ev in EVENT_RANK for w in ev.split("_")}
ANON_NETS = [ipaddress.ip_network("198.18.0.0/15"), ipaddress.ip_network("240.0.0.0/4")]
RE_ANON = re.compile(
    r"(?P<mac>(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:]))"
    r"|(?P<v4>(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?P<len>/\d{1,2}(?!\d))?)"
    r"|(?P<v6>(?<![\w:])[0-9A-Fa-f]*:[0-9A-Fa-f]*:[0-9A-Fa-f:]*(?![\w:]))"
    r"|(?P<keep>\b[A-Z][A-Z0-9]*::\w+|\\[nrt]|%[0-9A-Fa-f]{2})"
    r"|(?P<host>(?:[^\W_][\w-]*\.)+(?:(?:com|gov|org|net|edu|jus|mil|leg|mp|def|tc|co|ac)\.[A-Za-z]{2}"
    r"|(?!js\b|gz\b|md\b|py\b|sh\b|cs\b|do\b)[A-Za-z]{2}|com|net|org|gov|edu|mil|info|biz|app|dev|cloud|local|lan|corp|intra|intranet|internal|online|site|tech)(?![A-Za-z0-9-]))"
    r"|(?P<num>(?<!\d)\d{7,}(?!\d))"
    r"|(?P<word>[^\W\d_]{2,})")


class Anonymizer:
    """Troca nomes, IPs, hosts e certificados por valores ficticios, sempre os mesmos dentro de uma execucao."""

    def __init__(self):
        self.key, self.seen = secrets.token_bytes(16), {}

    def _n(self, kind, value):
        table = self.seen.setdefault(kind, {})
        return table.setdefault(value, len(table))

    def word(self, w):
        low = w.lower()
        if low in KEEP_WORDS:
            return w
        style = 0 if w == low else 1 if w == w.upper() else 2 if w == w.capitalize() else 3
        n, code = self._n("word", low if style < 3 else w), ""
        while True:  # so letras: um numero ao lado do nome nao se confunde com ele
            n, r = divmod(n, 26)
            code = chr(97 + r) + code
            if not n:
                break
            n -= 1
        fake = "nome" + code
        return (fake, fake.upper(), fake.capitalize(), "no" + "Me" + code)[style]

    def v4(self, text):
        ip, _, plen = text.partition("/")
        try:
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            return text
        n = int(addr)
        host = 0xFFFFFFFF >> int(plen) if plen and int(plen) <= 32 else 0
        is_net = bool(host) and not n & host  # '10.1.0.0/16' continua rede; '10.1.0.5/16' (self IP) continua endereco
        top = n >> 24
        if top in (0, 127) or top >= 224:  # mascaras, qualquer origem, multicast
            return text
        if addr.is_global:
            i = self._n("net", n >> 8)
            net = (int(ANON_NETS[0][0]) >> 8) + i if i < 512 else (int(ANON_NETS[1][0]) >> 8) + i - 512
        else:  # embaralha a rede sem sair da faixa privada; redes que contem outras continuam contendo
            fixed = 8 if top == 10 else 12 if top == 172 else 10 if top == 100 else 16
            net = n >> 8
            for bit in range(fixed, 24):
                prefix = b"%d:%d" % (bit, n >> (32 - bit))
                net ^= (hashlib.sha256(self.key + prefix).digest()[0] & 1) << (23 - bit)
        n = (net << 8) | (n & 255)
        if is_net:
            n &= ~host
        return str(ipaddress.IPv4Address(n)) + ("/" + plen if plen else "")

    def _sub(self, m):
        kind, s = m.lastgroup, m.group(0)
        if m.group("v4"):
            return self.v4(s)
        if kind == "mac":
            return "02:00:00:%02x:%02x:%02x" % tuple(self._n("mac", s.lower()).to_bytes(3, "big"))
        if kind == "v6":
            try:
                addr = ipaddress.IPv6Address(s)
            except ValueError:
                return re.sub(r"[^\W\d_]{2,}", lambda w: self.word(w.group(0)), s)
            if int(addr) < 2:
                return s
            return ("2001:db8::%x" if addr.is_global else "fd00::%x") % (self._n("v6", addr) + 1)
        if kind == "host":
            labels = re.sub(r"\.(?:(?:com|gov|org|net|edu|jus|mil|leg|mp|def|tc|co|ac)\.)?[A-Za-z]+$", "", s)
            return re.sub(r"[^\W\d_]{2,}|\d{7,}", lambda w: self._loose(w.group(0)), labels) + ".example"
        return s if kind == "keep" else self._loose(s)

    def _loose(self, s):
        return str(9000000 + self._n("num", s)) if s.isdigit() else self.word(s)

    def text(self, s):
        return RE_ANON.sub(self._sub, s)

    def deep(self, obj):
        if isinstance(obj, str):
            return self.text(obj)
        if isinstance(obj, (list, tuple, set)):
            return type(obj)(self.deep(x) for x in obj)
        return {k: self.deep(v) for k, v in obj.items()} if isinstance(obj, dict) else obj


# ---------------------------------------------------------------------------
# Comparacao entre dois equipamentos
# ---------------------------------------------------------------------------

COMPARE = [  # (titulo, prefixos do cabecalho tmsh)
    ("Virtual servers", ("ltm virtual",)), ("Pools", ("ltm pool",)), ("iRules", ("ltm rule",)),
    ("Policies (LTM, WAF e AFM)", ("ltm policy", "asm policy", "security firewall policy", "security firewall rule-list",
                                   "security ip-intelligence policy")),
    ("Perfis", ("ltm profile", "security dos profile", "security bot-defense profile")),
    ("Monitores, persistencia, SNAT e data-groups", ("ltm monitor", "ltm persistence", "ltm snatpool", "ltm data-group")),
]
IGNORED_KEYS = ("creation-time", "last-modified-time", "checksum", "revision", "status")
RE_ANY_IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:%\d+)?(?:/\d{1,2})?(?!\d)|(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")


def config_lines(header, body):
    """Configuracao em linhas comparaveis, sem datas e sem depender da ordem dos campos."""
    if header.startswith("ltm rule"):
        return [l.strip() for l in body.split("\n") if l.strip() and not l.strip().startswith(("definition-signature", "verification-"))]
    out = []

    def walk(items, path):
        for words, ch in items:
            key = " ".join(words)
            if not path and words and words[0] in IGNORED_KEYS:
                continue
            if ch is None:
                out.append(" > ".join(path + [key]))
            elif words and path == [] and header.startswith("ltm virtual") and words[0] in ("rules", "policies"):
                out.append("%s, na ordem: %s" % (key, ", ".join(listed(ch)) or "nenhuma"))
            elif not ch:
                out.append(" > ".join(path + [key]))
            else:
                if header.startswith("security firewall") and path == [] and key == "rules":
                    out.append("ordem das regras: " + ", ".join(" ".join(w) for w, _c in ch))
                walk(ch, path + [key])
    walk(parse_body(body), [])
    return out


def compare_objects(a, b):
    """{(tipo tmsh, nome): {title, status, a, b, ip}}; status: igual, ip, dif, soA ou soB."""
    out = {}
    for title, prefixes in COMPARE:
        for k in sorted(set(a.objects) | set(b.objects), key=lambda k: (k[1], k[0])):
            if not any(k[0] == p or k[0].startswith(p + " ") for p in prefixes):
                continue
            row = out[k] = {"title": title, "status": "soA" if k not in b.objects else "soB" if k not in a.objects else "igual", "a": [], "b": [], "ip": []}
            if row["status"] != "igual":
                continue
            la, lb = (Counter(config_lines(k[0], c.objects[k]) + (["modo do WAF: " + asm_mode(c.asm_policies.get(k[1], {}))] if k[0] == "asm policy" else []))
                      for c in (a, b))
            left, right, masked = list((la - lb).elements()), list((lb - la).elements()), {}
            for line in right:
                masked.setdefault(RE_ANY_IP.sub("<IP>", line), []).append(line)
            for line in left:
                twin = masked.get(RE_ANY_IP.sub("<IP>", line))
                if twin and RE_ANY_IP.search(line):
                    row["ip"].append([line, twin.pop(0)])
                else:
                    row["a"].append(line)
            row["b"] = [x for xs in masked.values() for x in xs]
            row["status"] = "dif" if row["a"] or row["b"] else "ip" if row["ip"] else "igual"
    return out


def compare(a, b):
    """Diferencas entre dois F5Config: so em um, diferentes e diferentes apenas nos IPs."""
    groups, objects = [], compare_objects(a, b)
    for title, _prefixes in COMPARE:
        mine = {k: r for k, r in objects.items() if r["title"] == title}
        kinds = set(k[0] for k in mine)
        pick = lambda st: [("%s (%s)" % (short(k[1]), k[0].split(" ", 1)[1]) if len(kinds) > 1 else short(k[1]), r) for k, r in mine.items() if r["status"] == st]
        rows = lambda st: [{"name": n, "a": r["a"], "b": r["b"], "ip": r["ip"]} for n, r in pick(st)]
        groups.append({"title": title, "onlyA": [n for n, _r in pick("soA")], "onlyB": [n for n, _r in pick("soB")],
                       "diff": rows("dif"), "ip": rows("ip"), "same": len(pick("igual"))})
    return groups


REFERS = {  # que tipos de objeto cada tipo pode citar no proprio corpo
    "ltm virtual": ("ltm pool", "ltm rule", "ltm policy", "ltm profile", "ltm persistence", "ltm snatpool", "security"),
    "ltm pool": ("ltm monitor",), "ltm policy": ("ltm pool", "asm policy"), "ltm profile": ("ltm profile",),
    "ltm monitor": ("ltm monitor",), "ltm persistence": ("ltm persistence",), "security firewall policy": ("security firewall rule-list",),
    "ltm rule": ("ltm pool", "ltm data-group", "asm policy"),
}


def used_objects(cfg, vname):
    """Objetos de que o VS depende, direta ou indiretamente (sem entrar em outros VSs)."""
    names = {}
    for k in cfg.objects:
        names.setdefault(k[1], []).append(k)
    todo, seen = [("ltm virtual", vname)], []
    while todo:
        k = todo.pop(0)
        if k in seen or k not in cfg.objects:
            continue
        seen.append(k)
        allowed = next((v for p, v in REFERS.items() if k[0] == p or k[0].startswith(p + " ")), ())
        code = k[0] == "ltm rule"
        for word in dict.fromkeys(re.findall(r"[^\s{}\"\[\];]+", cfg.objects[k])):
            part = part_of(k[1] if code else vname)
            for full_name in dict.fromkeys((full(word, part), full(word))):
                hits = [x for x in names.get(full_name, ()) if x[0].startswith(allowed)] if allowed else []
                todo += hits
                if hits:
                    break
    return seen[1:]


def relation(a, b, chosen=None):
    """Os dois F5 formam um cluster de failover ou sao standalone entre si? Informado (--modo) ou deduzido dos device groups."""
    own = [g for c in (a, b) for g, d in c.device_groups.items() if base(g) not in ("device_trust_group", "gtm")]
    hosts = [{x for x in (c.device, full(c.ident["host"])) if x} for c in (a, b)]

    def shared(kind):
        out = []
        for g in dict.fromkeys(own):
            da, db = a.device_groups.get(g), b.device_groups.get(g)
            if any(d and d["type"] == kind and set(d["devices"]) & hosts[0] and set(d["devices"]) & hosts[1] for d in (da, db)) or (
                    da and db and da["type"] == db["type"] == kind and da["devices"] == db["devices"] and len(da["devices"]) > 1):
                out.append(g)
        return out
    fail, sync = shared("sync-failover"), shared("sync-only")
    waf = [g for g in sync if any(c.device_groups.get(g, {}).get("asm") for c in (a, b))]
    names = lambda gs: ", ".join(base(g) for g in gs)
    if fail:
        found, why = "cluster", "os dois estao no grupo de failover %s (sync-failover)" % names(fail)
    elif a.has_cm and b.has_cm:
        found = "standalone"
        why = ("nao ha grupo de failover entre os dois; so o WAF e sincronizado, pelo grupo %s (sync-only)" % names(waf) if waf else
               "nao ha grupo de failover entre os dois; o grupo %s so sincroniza configuracao (sync-only)" % names(sync) if sync else
               "nao ha grupo de failover nem de sincronismo entre os dois")
    else:
        found, why = "", "os device groups nao constam na configuracao lida (bigip_base.conf)"
    warn = ""
    if chosen and found and chosen != found:
        warn = "O modo informado (%s) nao combina com a configuracao: %s." % (chosen, why)
    elif not chosen and not found:
        warn = "Nao foi possivel saber se os F5 sao standalone ou cluster: %s. Informe com --modo." % why
    return {"mode": chosen or found, "how": "informado" if chosen else "detectado" if found else "", "why": why, "warn": warn}


def repeated_ips(a, b, mode):
    """Enderecos do proprio F5 (VS, self IP, SNAT, NAT, gerencia) presentes nos dois equipamentos. Membros de pool nao contam."""
    def owned(cfg):
        out = {}
        def put(ip, part, kind, name, floating, vs=""):
            addr, _, rd = ip.partition("%")
            try:
                x = ipaddress.ip_address(addr)
            except ValueError:
                return  # any, nome ou vazio
            if x.is_unspecified or x.is_loopback or x.is_multicast:
                return
            out.setdefault(str(x), []).append({"text": ("%s %s" % (kind, name)).strip(), "floating": floating, "vs": vs,
                                                "rd": rd or cfg.partition_rd.get(part, "0")})
        for name, v in sorted(cfg.virtuals.items()):
            if v["mask"] not in ("", "any", "255.255.255.255", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"):
                continue  # VS de rede: nao e um endereco do F5
            notes = [n for n, on in (("desabilitado", v["disabled"]), ("ARP desligado", v["ip"] in cfg.arp_off)) if on]
            put(v["ip"], part_of(name), "VS", "%s:%s%s" % (short(name), v["port"] if v["port"] not in ("", "0") else "*",
                                                            " (%s)" % ", ".join(notes) if notes else ""), True, "vs:" + name)
        for kind, name, ip, floating in cfg.own_ips:
            put(ip, part_of(name), kind, short(name), floating)
        return out
    oa, ob, rows = owned(a), owned(b), []
    for ip in sorted(set(oa) & set(ob), key=lambda i: (ipaddress.ip_address(i).version, int(ipaddress.ip_address(i)))):
        ua, ub = oa[ip], ob[ip]
        rds = {u["rd"] for u in ua}, {u["rd"] for u in ub}
        level, note = "alta", "cada F5 precisa do seu proprio IP"
        if mode == "cluster":
            fixed = [u for u in ua + ub if not u["floating"]]
            level, note = ("alta", "endereco fixo de cada F5: nao pode repetir nem em cluster") if fixed else ("", "esperado em cluster: o IP acompanha o F5 ativo")
        elif not mode:
            level, note = "verificar", "problema se os F5 forem standalone"
        if level == "alta" and not rds[0] & rds[1]:
            level, note = "media", "route domains diferentes (%s e %s): confira se as redes sao isoladas" % ("/".join(sorted(rds[0])), "/".join(sorted(rds[1])))
        rows.append({"ip": ip, "a": [u["text"] for u in ua], "b": [u["text"] for u in ub], "level": level, "note": note,
                     "vs": sorted({u["vs"] for u in ua + ub if u["vs"]})})
    return rows


def compare_vs(ba, bb, mode=None):
    """Situacao de cada VS (igual, dif, soA, soB), contando os objetos que ele usa. IP diferente conta como igual."""
    objects = compare_objects(ba.cfg, bb.cfg)
    text = lambda k: "|".join(k)
    out = []
    for vname in sorted(set(ba.cfg.virtuals) | set(bb.cfg.virtuals)):
        me = ("ltm virtual", vname)
        used = list(dict.fromkeys(k for b in (ba, bb) for k in used_objects(b.cfg, vname)))
        st = objects[me]["status"] if me in objects else "dif"
        prot = [b.g.nodes["vs:" + vname]["info"]["protection"]["layers"] if vname in b.cfg.virtuals else [] for b in (ba, bb)]
        if st in ("igual", "ip"):
            sts = {objects[k]["status"] for k in used}
            plain = [[(l[0], l[1]) for l in p] for p in prot]
            st = "dif" if sts & {"dif", "soA", "soB"} or plain[0] != plain[1] else "igual"  # so o IP mudar e esperado
        out.append({"id": "vs:" + vname, "status": st, "objects": [text(me)] + [text(k) for k in used]})
    prefixes = {"ltm rule": "irule:", "ltm pool": "pool:", "ltm policy": "pol:", "asm policy": "waf:", "security firewall policy": "afm:",
                "security ip-intelligence policy": "ipi:", "ltm virtual": "vs:"}
    rel = relation(ba.cfg, bb.cfg, mode)
    return {"vs": out, "relation": rel, "repeated": repeated_ips(ba.cfg, bb.cfg, rel["mode"]), "objects": {text(k): dict(r, kind=k[0].split(" ", 1)[1] if k[0] != "asm policy" else "politica WAF", name=short(k[1]))
                                   for k, r in objects.items() if r["status"] != "igual" or any(text(k) in v["objects"] for v in out)},
            "nodes": {prefixes[k[0]] + k[1]: text(k) for k in objects if k[0] in prefixes}}


# ---------------------------------------------------------------------------
# Grafo
# ---------------------------------------------------------------------------


def wrap(text, width=40, max_lines=5):
    out = []
    for part in str(text).split("\n"):
        out.extend(textwrap.wrap(part, width, break_long_words=True, break_on_hyphens=False) or [""])
    if len(out) > max_lines:
        out = out[:max_lines]
        out[-1] = out[-1][: width - 1] + "\u2026"
    return "\n".join(out)


def node_size(label, typ):
    lines = label.split("\n")
    w = max(len(l) for l in lines) * 6.6 + 28
    h = len(lines) * 14 + 20
    if typ == "cond":
        w, h = w * 1.45, h * 1.9
    elif typ in ("fw", "afm", "waf", "reject", "redirect"):
        w += 24
    elif typ == "pool":
        h += 6
    return round(max(w, 60)), round(h)


def asm_mode(ap):
    if ap.get("inactive"):
        return "inativa"
    return {"enabled": "bloqueio", "disabled": "transparente"}.get(ap.get("mode"), "modo nao informado")


def fw_catch_all(rules):
    """Primeira regra AFM ativa que casa com qualquer trafego (None se nao houver)."""
    for r in rules:
        if (r["status"] == "enabled" and not r["schedule"] and r["action"] and r["proto"] in ("any", "")
                and not any(v for _k, v in r["src"] + r["dst"])):
            return r
    return None


def member_state(state):
    return {"available": "up", "offline": "down"}.get(state, state or "estado desconhecido")


class Graph:
    def __init__(self):
        self.nodes, self.edges, self._ek = {}, [], set()

    def node(self, nid, typ, label, **info):
        if nid not in self.nodes:
            lab = wrap(label)
            w, h = node_size(lab, typ)
            self.nodes[nid] = {"id": nid, "type": typ, "label": lab, "w": w, "h": h, "info": info}
        return nid

    def edge(self, s, t, label="", kind=""):
        k = (s, t, label)
        if k not in self._ek:
            self._ek.add(k)
            self.edges.append({"source": s, "target": t, "label": label, "kind": kind})


SEC_PROFILE_LABELS = {"dos": "DoS", "bot": "bot-defense", "asm": "interno da politica ASM"}
BUILTIN_PROFILES = {
    "tcp": "tcp", "f5-tcp-progressive": "tcp", "f5-tcp-wan": "tcp", "f5-tcp-lan": "tcp",
    "f5-tcp-optimized": "tcp", "mptcp-mobile-optimized": "tcp", "udp": "udp", "fastL4": "fastl4",
    "http": "http", "http-explicit": "http", "http2": "http2", "clientssl": "client-ssl",
    "clientssl-secure": "client-ssl", "serverssl": "server-ssl", "serverssl-insecure-compatible": "server-ssl",
    "oneconnect": "one-connect", "websecurity": "web-security (ASM)", "httpcompression": "http-compression",
    "wan-optimized-compression": "http-compression", "optimize-caching": "web-acceleration",
    "webacceleration": "web-acceleration", "stream": "stream", "ftp": "ftp", "dns": "dns",
}


EDGE_LABELS = {"waf": "habilita WAF", "waf-off": "desabilita WAF", "rewrite": "altera"}


class Builder:
    def __init__(self, cfg, nats=None, fqdns=None):
        self.cfg, self.nats, self.fqdns = cfg, nats or [], fqdns or {}
        self.g = Graph()
        self.alerts, self.flows = [], []
        self.branches = {}  # ("policy"|"irule", nome) -> ramos condicao -> destinos
        self.shared = {}  # alerta de VS -> [vs]
        self.vs_up = {}  # vs -> {'nat': [...], 'fqdn': [...], 'exposure': str}

    # -- nos de destino ------------------------------------------------------
    def pool_node(self, pname):
        nid = "pool:" + pname
        if nid in self.g.nodes:
            return nid
        p = self.cfg.pools.get(pname)
        if not p:
            self.alerts.append("Pool referenciado mas nao encontrado: %s" % pname)
            return self.g.node(nid, "missing", "pool %s\n(nao encontrado)" % short(pname), fields=[["Referencia", pname]])
        mons = p["monitor"]["names"]
        fields = [["Pool", pname], ["Balanceamento", p["lb"]], ["Monitor", p["monitor"]["text"]],
                  ["Membros", str(len(p["members"]))]]
        if p["min_up"]:
            fields.append(["Min. membros ativos", p["min_up"]])
        for m in mons:
            mi = self.cfg.monitors.get(m)
            if not mi:
                fields.append(["Monitor " + short(m), "definicao nao consta na configuracao lida (pode ser padrao do sistema)"])
                continue
            det = mi["type"]
            if mi["send"]:
                det += "\nsend: " + mi["send"]
            if mi["recv"]:
                det += "\nrecv: " + mi["recv"]
            fields.append(["Monitor " + short(m), det])
        if not mons and p["members"]:
            own = [m for m in p["members"] if m["monitor"] != "nenhum"]
            nodes = [m for m in p["members"] if (self.cfg.nodes.get(full(m["node"], part_of(m["name"]))) or {}).get("monitor")]
            if len(own) < len(p["members"]):
                self.alerts.append("Pool sem monitor: %s. %s" % (pname, "Os nodes tem monitor proprio, mas a porta do servico nao e testada."
                                   if len(nodes) == len(p["members"]) else "Se um servidor cair, o F5 continua enviando trafego para ele."
                                   + (" So parte dos membros tem monitor proprio." if own else "")))
        self.g.node(nid, "pool", "%s\n%s \u00b7 %d membro(s)" % (short(pname), p["lb"], len(p["members"])),
                    fields=fields, raw=p["raw"])
        if not p["members"]:
            self.alerts.append("Pool sem membros: %s" % pname)
        for m in p["members"]:
            mid = "mem:%s:%s" % (m["addr"], m["port"])
            label = "%s:%s" % (strip_rd(m["addr"]), m["port"])
            if m["node"] and m["node"] != m["addr"]:
                label += "\n" + m["node"]
            if m["state"]:
                label += "\n(" + ", ".join(m["state"]) + ")"
            st, when = self.cfg.pool_status.get((pname, m["name"])), self.cfg.ident.get("status_date") or "data nao informada"
            real = "nao informado: 'habilitado' e so a configuracao, nao diz se o servidor responde"
            if st:
                real = "%s, coletado em %s%s" % (member_state(st["state"]), when, "\n" + st["reason"] if st["reason"] else "")
                label += "\n%s em %s" % (member_state(st["state"]), when)
            fields = [["Endereco", m["addr"]], ["Porta", m["port"]], ["Node", m["node"]],
                      ["Monitor proprio", m["monitor"] if m["monitor"] != "nenhum" else "-"],
                      ["Configuracao", ", ".join(m["state"]) or "habilitado"], ["Estado real (saude)", real]]
            old = self.g.nodes.get(mid)
            if old and old["info"]["fields"] != fields:  # mesmo endereco em pools com configuracao diferente
                mid += "@" + pname
            self.g.node(mid, "member", label, fields=fields)
            self.g.edge(nid, mid)
        return nid

    def members_str(self, pname):
        p = self.cfg.pools.get(pname)
        if not p:
            return ""
        return "; ".join("%s:%s" % (strip_rd(m["addr"]), m["port"]) for m in p["members"])

    def target(self, kind, target, part, src, idx, member=""):
        """Cria o no de destino e retorna (id, descricao_para_csv)."""
        g = self.g
        dynamic = "$" in target or "[" in target
        if kind == "rewrite":
            return g.node("rw:%s:%d" % (src, idx), "rewrite", target, fields=[["O que faz", target]]), target.replace("\n", " ")
        if kind == "pool":
            if dynamic:
                return g.node("dyn:%s:%d" % (src, idx), "dynamic", "pool dinamico\n%s" % target,
                              fields=[["Expressao", target]]), "pool dinamico " + target
            pname = resolve(self.cfg.pools, target, part)
            pid = self.pool_node(pname)
            if member:
                mid = "node:" + member
                g.node(mid, "node", "member %s" % member, fields=[["Selecao direta de membro", member]])
                g.edge(pid, mid, "member")
            return pid, pname
        if kind == "node":
            if dynamic:
                return g.node("dyn:%s:%d" % (src, idx), "dynamic", "node dinamico\n%s" % target,
                              fields=[["Expressao", target]]), "node dinamico " + target
            return g.node("node:" + target, "node", "node %s" % target, fields=[["Node", target]]), "node " + target
        if kind == "virtual":
            if dynamic:
                return g.node("dyn:%s:%d" % (src, idx), "dynamic", "virtual dinamico\n%s" % target,
                              fields=[["Expressao", target]]), "virtual dinamico " + target
            vname = resolve(self.cfg.virtuals, target, part)
            vid = "vs:" + vname
            if vid not in g.nodes:
                g.node(vid, "missing", "VS %s\n(nao encontrado)" % short(vname), fields=[["Referencia", vname]])
            return vid, "virtual " + vname
        if kind == "redirect":
            return g.node("redir:%s:%d" % (src, idx), "redirect", "FIM: redirect\n%s" % target,
                          fields=[["Location", target]]), "redirect " + target
        if kind == "respond":
            return g.node("resp:%s:%d" % (src, idx), "redirect", "FIM: responde %s" % target,
                          fields=[["Resposta", target]]), "respond " + target
        if kind == "reject":
            return g.node("rej:%s:%d" % (src, idx), "reject", "FIM: %s" % target, fields=[["Acao", target], ["Efeito", "encerra a conexao ou a requisicao aqui"]]), target
        if kind == "waf":
            if not target or dynamic:
                return g.node("waf:%s:%d" % (src, idx), "waf", "WAF (ASM)\n%s" % (target or "politica do VS"),
                              fields=[["Politica ASM/AWAF", target or "a politica ja associada ao VS"]]), "WAF"
            wname = resolve(self.cfg.asm_policies, target, part)
            ap = self.cfg.asm_policies.get(wname, {})
            mode = asm_mode(ap)
            return g.node("waf:" + wname, "waf", "WAF (ASM)\n%s%s" % (short(wname), "\n(%s)" % mode if ap else ""),
                          fields=[["Politica ASM/AWAF", wname], ["Modo", mode]], raw=ap.get("raw", "")), "WAF " + wname
        if kind == "waf-off":
            return g.node("wafoff:%s:%d" % (src, idx), "wafon", "desabilita o WAF",
                          fields=[["Acao", "asm disable"]]), "WAF desabilitado"
        return g.node("other:%s:%d" % (src, idx), "dynamic", target, fields=[["Acao", target]]), target

    # -- objetos -------------------------------------------------------------
    def policy(self, vsname, pname, order, row_base):
        g, part = self.g, part_of(vsname)
        pid = "pol:" + pname
        pol = self.cfg.policies.get(pname)
        if not pol:
            g.node(pid, "missing", "policy %s\n(nao encontrada)" % short(pname), fields=[["Referencia", pname]])
            self.alerts.append("LTM policy referenciada mas nao encontrada: %s" % pname)
            self.branches[("policy", pname)] = []
            return pid
        branches = self.branches[("policy", pname)] = []
        new = pid not in g.nodes
        g.node(pid, "policy", "LTM policy %s\n%s" % (short(pname), pol["strategy"]),
               fields=[["Policy", pname], ["Estrategia", pol["strategy"]],
                       ["Requires", ", ".join(pol["requires"]) or "-"],
                       ["Controls", ", ".join(pol["controls"]) or "-"],
                       ["Regras", str(len(pol["rules"]))]], raw=pol["raw"])
        for ri, rule in enumerate(pol["rules"]):
            rid = "polrule:%s/%s" % (pname, rule["name"])
            conds = rule["conditions"]
            cond_txt = " E ".join(conds) if conds else "sem condicao (sempre)"
            acts = [policy_action(a) for a in rule["actions"]]
            if new:
                g.node(rid, "cond", "%s\n%s" % (rule["name"], cond_txt),
                       fields=[["Policy", pname], ["Regra", rule["name"]], ["Ordinal", rule["ordinal"]],
                               ["Condicoes", "\n".join(conds) or "nenhuma"],
                               ["Acoes", "\n".join(" ".join(a) for a in rule["actions"]) or "nenhuma"],
                               ["Descricao", rule["description"] or "-"]])
                g.edge(pid, rid, "#%s" % rule["ordinal"])
            event = policy_event(rule)
            branch = {"cond": rid, "say": cond_txt if conds else "", "name": rule["name"], "event": event, "label": "#%s" % rule["ordinal"], "targets": []}
            branches.append(branch)
            for ai, (kind, tgt) in enumerate(acts):
                if kind == "other":
                    kind = "rewrite"
                tid, desc = self.target(kind, tgt, part, rid, ai)
                lab = EDGE_LABELS.get(kind, kind)
                branch["targets"].append([tid, lab])
                g.edge(rid, tid, lab, "virtual" if kind == "virtual" else "")
                if kind == "rewrite":
                    continue
                self.flows.append(dict(row_base, mecanismo="%d. LTM policy" % order, objeto=pname, _event=event,
                                       evento="", condicao="%s: %s" % (rule["name"], cond_txt),
                                       acao=kind, destino=desc,
                                       membros=self.members_str(desc) if kind == "pool" else ""))
            others = [" ".join(a) for (k, _), a in zip(acts, rule["actions"]) if k == "other"]
            if others and not any(k != "other" for k, _ in acts):
                self.flows.append(dict(row_base, mecanismo="%d. LTM policy" % order, objeto=pname, evento="", _event=event,
                                       condicao="%s: %s" % (rule["name"], cond_txt), acao="outras",
                                       destino="; ".join(others), membros=""))
        return pid

    def irule(self, vsname, rname, order, row_base):
        g, part = self.g, part_of(vsname)
        iid = "irule:" + rname
        ir = self.cfg.irules.get(rname)
        branches = self.branches[("irule", rname)] = []
        if not ir:
            if base(rname) == "_sys_https_redirect":
                url = "https://[HTTP::host][HTTP::uri]"
                g.node(iid, "irule", "iRule %s\n(sistema)" % short(rname), fields=[["iRule", rname]])
                tid, desc = self.target("redirect", url, part, rname, 0)
                g.edge(iid, tid, "HTTP_REQUEST \u00b7 redirect")
                branches.append({"cond": None, "say": "", "line": 1, "targets": [[tid, "redirect"]]})
                self.flows.append(dict(row_base, mecanismo="%d. iRule" % order, objeto=rname, evento="HTTP_REQUEST",
                                       condicao="-", acao="redirect", destino=desc, membros=""))
            elif base(rname).startswith("_sys_"):
                g.node(iid, "irule", "iRule %s\n(sistema)" % short(rname), fields=[["iRule", rname]])
            else:
                g.node(iid, "missing", "iRule %s\n(nao encontrada)" % short(rname), fields=[["Referencia", rname]])
                self.alerts.append("iRule referenciada mas nao encontrada: %s" % rname)
            return iid
        if "findings" not in ir:
            ir["blocks"] = irule_blocks(ir["code"])
            ir["findings"] = [a for b in ir["blocks"] for a in b["acts"] if a["kind"][0] != "-"]
        findings = ir["findings"]
        events = sorted(set(b["event"] for b in ir["blocks"]))
        new = iid not in g.nodes
        g.node(iid, "irule", "iRule %s\n%s" % (short(rname), ", ".join(events) or "-"),
               fields=[["iRule", rname], ["Eventos", ", ".join(events) or "-"],
                       ["Destinos detectados", str(len([f for f in findings if f["kind"] != "rewrite"]))]], code=ir["code"], raw="")
        # data-groups com valores que sao pools (selecao dinamica)
        dg_pools = []
        for dname, dg in self.cfg.datagroups.items():
            if re.search(r"(?<![\w/-])%s(?![\w-])" % re.escape(base(dname)), ir["code"]):
                pools = [v for _k, v in dg["records"] if v and resolve(self.cfg.pools, v, part) in self.cfg.pools]
                pools += [k for k, _v in dg["records"] if resolve(self.cfg.pools, k, part) in self.cfg.pools]
                if pools:
                    dg_pools.append((dname, sorted(set(pools))))
        cond_ids = {}
        for idx, f in enumerate(findings):
            src = iid
            if f["cond"]:
                key = (f["event"], f["cond"])
                if key not in cond_ids:
                    cid = "ircond:%s:%d" % (rname, len(cond_ids))
                    cond_ids[key] = cid
                    g.node(cid, "cond", "%s\n%s%s" % (f["event"], "" if f["say"].startswith("senao") else "se ", f["say"]),
                           fields=[["iRule", rname], ["Evento", f["event"]], ["Condicao", f["say"]], ["No codigo", f["cond"]]],
                           code=ir["code"], lines=[])
                    g.edge(iid, cid)
                src = cond_ids[key]
                lines = g.nodes[src]["info"].setdefault("lines", [])
                if f["line"] not in lines:
                    lines.append(f["line"])
            tid, desc = self.target(f["kind"], f["target"], part, "%s#%d" % (rname, idx), idx, f["member"])
            kind_lab = EDGE_LABELS.get(f["kind"], f["kind"])
            branches.append({"cond": src if f["cond"] else None, "say": f["say"], "line": f["line"], "targets": [[tid, "%s \u00b7 L%d" % (
                kind_lab + (" membro " + f["member"] if f["member"] else ""), f["line"])]]})
            lab = "%s \u00b7 L%d" % (kind_lab, f["line"]) if f["cond"] else "%s \u00b7 %s \u00b7 L%d" % (f["event"], kind_lab, f["line"])
            g.edge(src, tid, lab, "virtual" if f["kind"] == "virtual" else "")
            if g.nodes[tid]["type"] in ("redirect", "reject", "dynamic", "node", "rewrite", "wafon"):
                g.nodes[tid]["info"].setdefault("code", ir["code"])
                g.nodes[tid]["info"].setdefault("lines", [f["line"]])
            if f["kind"] == "pool" and re.search(r"[$\[]", f["target"]):
                self.alerts.append("iRule com pool dinamico: %s (linha %d)" % (rname, f["line"]))
                for dname, pools in dg_pools:
                    for pn in pools:
                        pid = self.pool_node(resolve(self.cfg.pools, pn, part))
                        g.edge(tid, pid, "via data-group %s" % short(dname))
                        self.flows.append(dict(row_base, mecanismo="%d. iRule" % order, objeto=rname, evento=f["event"],
                                               condicao="%s (via data-group %s)" % (f["say"] or "-", short(dname)),
                                               acao="pool", destino=resolve(self.cfg.pools, pn, part), linha=f["line"],
                                               membros=self.members_str(resolve(self.cfg.pools, pn, part))))
            self.flows.append(dict(row_base, mecanismo="%d. iRule" % order, objeto=rname, evento=f["event"],
                                   condicao=f["say"] or "-", _cond=f["cond"], acao="altera" if f["kind"] == "rewrite" else f["kind"], destino=desc,
                                   membros=self.members_str(desc) if f["kind"] == "pool" else "",
                                   linha=f["line"]))
        return iid

    # -- montagem ------------------------------------------------------------
    def build(self):
        cfg, g = self.cfg, self.g
        # cria todos os VS primeiro (para links virtual -> virtual)
        for vname, v in sorted(cfg.virtuals.items()):
            dest = "%s:%s" % (v["ip"], v["port"] or "*")
            g.node("vs:" + vname, "vs", "VS %s\n%s%s" % (short(vname), dest, " (desabilitado)" if v["disabled"] else ""))
        self.map_upstream()
        for vname, v in sorted(cfg.virtuals.items()):
            vid = "vs:" + vname
            dest = "%s:%s" % (v["ip"], v["port"] or "*")
            up = self.vs_up.get(vname, {"nat": [], "fqdn": [], "exposure": ""})
            row_base = {"virtual_server": vname, "destino_vs": dest, "estado": "desabilitado" if v["disabled"] else "habilitado",
                        "fqdns": "; ".join(sorted(set(up["fqdn"]))), "nat_entrada": "; ".join(sorted(set(up["nat"]))),
                        "exposicao": up["exposure"],
                        "linha": ""}
            order = 1
            for pname in v["policies"]:
                self.policy(vname, pname, order, row_base)
                g.edge(vid, "pol:" + pname, "LTM policy")
                order += 1
            for rname in v["rules"]:
                self.irule(vname, rname, order, row_base)
                g.edge(vid, "irule:" + rname, "iRule")
                order += 1
            if v["pool"]:
                pid = self.pool_node(v["pool"])
                g.edge(vid, pid, "default pool", "default")
                self.flows.append(dict(row_base, mecanismo="default pool", objeto="", evento="",
                                       condicao="nenhuma regra selecionou outro destino" if order > 1 else "sempre",
                                       acao="pool", destino=v["pool"], membros=self.members_str(v["pool"])))
            if not v["pool"] and order == 1:
                self.alerts.append("VS sem default pool, policy ou iRule: %s" % vname)
                self.flows.append(dict(row_base, mecanismo="-", objeto="", evento="", condicao="-",
                                       acao="nenhuma", destino="", membros=""))
            if v["disabled"]:
                self.alerts.append("VS desabilitado: %s" % vname)
            g.nodes[vid]["info"] = {"fields": self.vs_fields(vname, v, up), "raw": v["raw"]}
        self.protect()
        self.traffic_alerts()
        for vname, v in cfg.virtuals.items():
            g.nodes["vs:" + vname]["info"]["steps"] = self.steps(vname, v)
        self.order_flows()
        for text, names in self.shared.items():
            self.alerts.append("%s (VS: %s%s)" % (text, ", ".join(names[:3]), " +%d" % (len(names) - 3) if len(names) > 3 else ""))
        return self

    def notice(self, vname, level, text):
        """Alerta de um VS: aparece no VS e, agrupado, na lista geral."""
        mine = self.g.nodes["vs:" + vname]["info"].setdefault("notices", [])
        if [level, text] not in mine:
            mine.append([level, text])
            self.shared.setdefault(text, []).append(short(vname))

    def traffic_alerts(self):
        """Redirect para http, stream que nao cobre o VS, 403/404 virando redirect e event disable sem fechar a conexao."""
        cfg = self.cfg
        for vname, v in sorted(cfg.virtuals.items()):
            types = self.profile_types(v)
            finds, hosts = [], set(h.lower() for h in self.vs_up.get(vname, {}).get("fqdn", ()))
            for p, _c in v["profiles"]:
                src = (cfg.profiles.get(p) or {}).get("stream")
                if src and src[0]:
                    pairs = [(src[0], src[1])] if src[0][0].isalnum() else stream_pairs(src[0]) or [(src[0], src[1])]
                    finds.append(("O perfil stream " + short(p), pairs))
            jumps = []  # (de onde vem, URL, condicao)
            for pname in v["policies"]:
                for r in (cfg.policies.get(pname) or {"rules": []})["rules"]:
                    text = " ".join(r["conditions"])
                    if "http-host" in text:
                        hosts |= set(x.strip().lower() for g_ in re.findall(r"\{([^}]*)\}", text) for x in g_.split("|") if "." in x)
                    for kind, tgt in map(policy_action, r["actions"]):
                        if kind == "redirect":
                            jumps.append(("A regra '%s' da policy %s" % (r["name"], short(pname)), tgt, text if "http-status" in text else ""))
            for rname in v["rules"]:
                for b in (cfg.irules.get(rname) or {}).get("blocks", ()):
                    for a in b["acts"]:
                        where = "A iRule %s (linha %d)" % (short(rname), a["line"])
                        if "HTTP::host" in a["cond"]:
                            hosts |= set(h.lower() for h in re.findall(r"(?<![\w.-])[\w-]+(?:\.[\w-]+)+(?![\w.-])", a["cond"]) if not is_ip(h))
                        if a["kind"] in ("redirect", "respond") and (a["kind"] == "redirect" or "->" in a["target"]):
                            jumps.append((where, a["target"].split(" -> ")[-1], a["cond"] if "HTTP::status" in a["cond"] else ""))
                        if a["target"].startswith("troca no conteudo"):
                            finds.append((where, [tuple(l.split(" -> ", 1)) for l in a["target"].split("\n")[1:] if " -> " in l]))
                    if "http" in types or "http2" in types:
                        self.event_alerts(vname, rname, b)
            for where, url, status in jumps:
                if url.strip('"').lower().startswith("http://") and "client-ssl" in types:
                    self.notice(vname, "media", "%s redireciona para http:// em um VS HTTPS: %s" % (where, url))
                if re.search(r"\b40[34]\b", status):
                    self.notice(vname, "media", "%s transforma erro 403/404 em redirect para %s. O usuario e os monitores deixam de ver o erro real." % (where, url))
            for where, pairs in finds:
                urls = [m for f, _r in pairs for m in [re.match(r"(?i)(?:https?:)?//([^/:\s]+)(:\d+)?|([\w-]+(?:\.[\w-]+)+)(:\d+)?", f)] if m]
                if not urls:
                    continue
                if all((m.group(2) or m.group(4)) == ":80" for m in urls):
                    self.notice(vname, "media", "%s so troca URLs com ':80'. Links sem a porta passam sem alteracao." % where)
                names = set((m.group(1) or m.group(3)).lower() for m in urls)
                if any(re.search(r"[$\[]", n) for n in names):
                    continue  # host calculado na hora
                if hosts and not names & hosts:
                    self.notice(vname, "media", "%s troca URLs de %s, mas nenhum e host deste VS (%s)." % (
                        where, ", ".join(sorted(names)[:3]), ", ".join(sorted(hosts)[:3])))
                elif not hosts:
                    self.notice(vname, "baixa", "%s troca URLs de %s. Nao foi possivel conferir com o host do VS: informe --fqdns ou --zone." % (
                        where, ", ".join(sorted(names)[:3])))

    def event_alerts(self, vname, rname, block):
        for a in block["stops"]:
            whole = a["target"] == "all"
            closes = any(x["closes"] and a["path"][:len(x["path"])] == x["path"] for x in block["acts"])
            if closes or (block["event"] not in ("HTTP_REQUEST", "HTTP_RESPONSE", "HTTP_REQUEST_DATA", "HTTP_RESPONSE_DATA")):
                continue
            again = any("event" == x["text"].split()[0] and "enable" in x["text"] for b in self.cfg.irules[rname]["blocks"] for x in b["acts"])
            self.notice(vname, "media" if whole else "baixa",
                        "A iRule %s (linha %d) usa '%s' sem fechar a conexao. O efeito continua nas proximas requisicoes do mesmo keep-alive: %s.%s" % (
                            short(rname), a["line"], a["text"].rstrip(";"),
                            "nenhuma iRule roda mais nelas" if whole else "o evento %s fica desligado nelas" % (a["target"] or block["event"]),
                            " Ha 'event enable' na mesma iRule; confira se ele religa a tempo." if again else ""))

    # -- ordem de execucao ---------------------------------------------------
    def balance_node(self, vname, v, chosen):
        """Passo do balanceamento: persistencia, fallback e metodo de cada pool possivel."""
        def persist(p):
            pi = self.cfg.persist.get(p)
            return "%s (%s)" % (short(p), pi["type"]) if pi and pi["type"] != base(p) else short(p)
        main = ", ".join(persist(p) for p in v["persist"]) or "nenhuma"
        fb = persist(full(v["fallback_persist"], part_of(vname))) if v["fallback_persist"] not in ("", "none") else "nenhum"
        pools = [v["pool"]] * bool(v["pool"]) + [p for p in chosen if p != v["pool"]]
        lbs = ["%s: %s" % (short(p), self.cfg.pools[p]["lb"]) for p in pools if p in self.cfg.pools]
        nid = self.g.node("lb:" + vname, "balance", "Balanceamento", fields=[
            ["Persistencia", main], ["Persistencia de fallback", fb], ["Default pool", v["pool"] or "nenhum"],
            ["Metodo por pool", "\n".join(lbs) or "-"]])
        same = set(x.split(": ")[-1] for x in lbs)
        return nid, ["persistencia: " + main, "fallback: " + fb, "metodo: " + (same.pop() if len(same) == 1 else "varia por pool" if same else "-")]

    def policy_covers(self, pname, kinds):
        """True se toda requisicao sai da LTM policy com uma das acoes de kinds."""
        pol = self.cfg.policies.get(pname)
        if not pol:
            return False
        hits = [(any(k in kinds for k, _t in map(policy_action, r["actions"])), not r["conditions"]) for r in pol["rules"]
                if policy_event(r) != "HTTP_RESPONSE"]
        if pol["strategy"] == "all-match":
            return any(h and always for h, always in hits)
        if pol["strategy"] == "best-match":
            return bool(hits) and all(h for h, _a in hits) and any(a for _h, a in hits)
        for h, always in hits:
            if not h or always:
                return h
        return False

    def waf_step(self, vname, x_all):
        """Um passo so de inspecao; varias politicas viram alternativas, cada uma com sua condicao."""
        g, alts = self.g, {}
        for x in x_all:
            for b in x["branches"]:
                for tid, _l in b["targets"]:
                    if g.nodes[tid]["type"] == "waf":
                        alts.setdefault(tid, []).append((b.get("cond") if b.get("say") else None, "%s: %s" % (x["title"], b["name"]) if b.get("name") else x["title"], b.get("say", "")))
        if not alts:
            return None
        if len(alts) == 1:
            (tid, ways), = alts.items()
            name = tid[4:] if tid[4:].startswith("/") else ""
            always = any(not c for c, _w, _s in ways)
            return tid, short(name) or "politica do VS", asm_mode(self.cfg.asm_policies.get(name, {})) + ("" if always else "\nso se foi habilitado antes"), []
        branches = []
        for i, (tid, ways) in enumerate(alts.items()):
            cid = ways[0][0]
            if len(ways) > 1 or not cid:
                txt = "\nOU ".join(dict.fromkeys(s_ or "sempre (%s)" % w for _c, w, s_ in ways))
                cid = g.node("wafcond:%s:%d" % (vname, i), "cond", txt, fields=[["Habilitado por", "\n".join(w for _c, w, _s in ways)], ["Condicao", txt]])
            branches.append({"cond": cid, "label": "alternativa %d" % (i + 1), "targets": [[tid, "inspeciona"]]})
        nid = g.node("wafstep:" + vname, "waf", "WAF inspeciona", fields=[["Politicas possiveis", "\n".join(g.nodes[t]["label"].replace("\n", " ") for t in alts)]])
        always = any(not c for ways in alts.values() for c, _w, _s in ways)
        return nid, "%d politicas alternativas" % len(alts), "cada requisicao passa por uma so" + ("" if always else "\nsem condicao atendida, passa sem WAF"), branches

    def steps(self, vname, v):
        """Passos de uma conexao neste VS, na ordem em que o BIG-IP os executa."""
        g, cfg, raw = self.g, self.cfg, []
        info = g.nodes["vs:" + vname]["info"]

        def add(rank, sub_, event, nid, title, note="", branches=(), **key):
            raw.append(dict(key, rank=(rank,) + sub_, event=event, node=nid, title=title, note=note, branches=list(branches)))

        # em cada contexto (global, route domain, VS) a reputacao de IP vem antes das regras do AFM
        ctx_n = lambda ctx: 0 if ctx == "global" else 2 if ctx == "virtual server" else 1
        for ctx, nid in info.pop("ipi"):
            add(AFM_RANK, (ctx_n(ctx), 0, 0), "IP Intelligence " + ctx, nid, g.nodes[nid]["label"].split("\n")[1], "reputacao do IP de origem")
        for i, a in enumerate(info["protection"]["afm"]):
            add(AFM_RANK, (ctx_n(a["ctx"]), 1, i), "AFM " + a["ctx"], a["id"], g.nodes[a["id"]]["label"].split("\n")[0], "" if a["enforced"] else "staged: so registra")
        for side, rank, title in (("client-ssl", 41, "TLS com o cliente"), ("server-ssl", 76, "TLS com o servidor")):
            nid = self.tls_node(vname, v, side)
            if nid:
                add(rank, (2, 0, 0), title, nid, g.nodes[nid]["label"].replace("\n", " "), "o F5 abre o trafego aqui" if rank == 41 else "o F5 cifra de novo ate o servidor")
        for i, pname in enumerate(v["policies"]):
            br = self.branches.get(("policy", pname), [])
            evs = sorted(set(b["event"] for b in br), key=EVENT_RANK.get) or ["HTTP_REQUEST"]
            for ev in evs:
                add(EVENT_RANK[ev], (0, 0, i), ev, "pol:" + pname, "LTM policy " + short(pname),
                    cfg.policies.get(pname, {}).get("strategy", ""), [b for b in br if b["event"] == ev], policy=pname,
                    ends_all=len(evs) == 1 and self.policy_covers(pname, ENDS), done=self.policy_covers(pname, ENDS + CHOOSES), halts=False)
        for i, rname in enumerate(v["rules"]):
            ir, br = cfg.irules.get(rname), self.branches.get(("irule", rname), [])
            if not ir:
                known = base(rname) == "_sys_https_redirect"
                add(EVENT_RANK["HTTP_REQUEST"] if known else UNKNOWN_RANK, (1, 500, i), "HTTP_REQUEST" if known else "evento desconhecido",
                    "irule:" + rname, "iRule " + short(rname), "iRule de sistema" if base(rname).startswith("_sys_") else "nao encontrada",
                    br, irule=rname, first=0, last=1, ends_all=known, done=known, halts=not known)
                continue
            for b in ir["blocks"]:
                if b["event"] == "RULE_INIT":  # roda ao carregar a configuracao, nao por conexao
                    continue
                mine = [x for x in br if b["first"] <= x["line"] <= b["last"]]
                notes = ["priority %d" % b["priority"]] if b["priority"] != 500 else []
                if not mine:
                    notes.append(describe(b))
                notes += list(dict.fromkeys(("event disable all%s: nenhum evento roda mais nesta conexao" if a["target"] == "all" else
                                             "event disable%%s: %s nao roda mais nesta conexao" % (a["target"] or "este evento"))
                                            % (" (em parte dos casos)" if a["cond"] else "") for a in b["stops"]))
                if b["event"] not in EVENT_RANK:
                    notes.append("posicao nao determinada")
                add(EVENT_RANK.get(b["event"], UNKNOWN_RANK), (1, b["priority"], i), b["event"], "irule:" + rname,
                    "iRule " + short(rname), "\n".join(notes), mine, irule=rname, first=b["first"], last=b["last"],
                    ends_all=covers(b["tree"], ENDS)[0], done=covers(b["tree"], ENDS + CHOOSES)[0], halts=bool(b["stops"]))
        waf = self.waf_step(vname, raw)
        if waf:
            add(WAF_RANK, (0, 0, 0), "WAF inspeciona", *waf, waf=True)
        chosen = list(dict.fromkeys(t for x in raw for b in x["branches"] for t, _l in b["targets"] if g.nodes[t]["type"] in ("pool", "node", "vs", "dynamic")))
        chosen_pools = [t[5:] for t in chosen if t.startswith("pool:")]
        if v["pool"] or chosen_pools:
            nid, notes = self.balance_node(vname, v, chosen_pools)
            sure, before = None, sorted((x for x in raw if x["rank"][0] < POOL_RANK), key=lambda x: x["rank"])
            is_http = bool(self.profile_types(v) & {"http", "http2"})
            for x in before:  # um passo que sai sem escolher e desliga eventos impede de concluir pelos seguintes
                if x.get("done") and (is_http or not x["event"].startswith("HTTP")):
                    sure = x
                    break
                if x.get("halts"):
                    break
            if not v["pool"]:
                notes.append("sem default pool: so segue quem recebeu um pool acima")
            elif sure:
                notes.append("default pool nao e usado: todos os caminhos ja escolhem destino ou encerram")
                self.notice(vname, "baixa", "O default pool %s nao e usado: em %s, todos os caminhos ja escolhem destino ou encerram a requisicao." % (short(v["pool"]), sure["title"]))
            elif chosen:
                notes.append("default pool so se nada acima escolheu destino")
            add(POOL_RANK, (0, 0, 0), "Balanceamento", nid, "default pool " + short(v["pool"]) if v["pool"] else "pool escolhido acima", "\n".join(notes),
                [{"cond": None, "targets": [["pool:" + v["pool"], "default pool" + (" (nao usado)" if sure else "")]]}] if v["pool"] else [], default=True)

        out = []
        ordered = sorted(raw, key=lambda x: x["rank"])
        waf_n = next((n for n, x in enumerate(ordered, 1) if x.get("waf")), 0)

        def show(t, lab):
            """Destino de um ramo: 'habilita WAF' nao e o fim, a inspecao vem no passo do WAF."""
            node = g.nodes[t]
            if node["type"] != "waf":
                return [t, lab]
            text = wrap("habilita WAF\n%s\n(inspecao no passo %d)" % (short(t[4:]) if t[4:].startswith("/") else "politica do VS", waf_n))
            w, h = node_size(text, "wafon")
            return [t, lab.replace("habilita WAF", "").strip(" \u00b7"), {"label": text, "w": w, "h": h, "type": "wafon"}]
        for n, x in enumerate(ordered, 1):
            label = wrap("%d. %s\n%s%s" % (n, x["event"], x["title"], "\n(%s)" % x["note"].replace("\n", ")\n(") if x["note"] else ""), 34, 12)
            typ = g.nodes[x["node"]]["type"]
            ends = any(g.nodes[t]["type"] in ("redirect", "reject") for b in x["branches"] for t, _l in b["targets"])
            w, h = node_size(label, typ)
            out.append({"n": n, "event": x["event"], "node": x["node"], "type": typ, "title": x["title"], "note": x["note"].replace("\n", "; "),
                        "label": label, "w": w, "h": h,
                        "ends": "" if not ends else "all" if x.get("ends_all") else "some",
                        "branches": [{"cond": b.get("cond"), "label": b.get("label"),
                                      "targets": [show(*t) if not x.get("waf") else t for t in b["targets"]]} for b in x["branches"]]})
            for row in self.flows:
                if row["virtual_server"] != vname:
                    continue
                if x.get("default"):
                    hit = row["mecanismo"] == "default pool"
                elif x.get("policy"):
                    hit = row.get("_event") == x["event"] and row["objeto"] == x["policy"]
                else:
                    hit = bool(x.get("irule")) and row["objeto"] == x["irule"] and x["first"] <= (row.get("linha") or 0) <= x["last"]
                if hit:
                    row["_step"] = n
        for e in g.edges:
            nums = [str(x["n"]) for x in out if x["node"] == e["target"]] if e["source"] == "vs:" + vname else []
            if nums and e["kind"] != "default":
                e["label"] = "%s \u00b7 passo %s" % (e["label"], ", ".join(nums))
        return out

    def order_flows(self):
        """CSV na ordem de execucao; o numero do mecanismo e o do passo no mapa."""
        for row in self.flows:
            if row.get("_step") and row["mecanismo"] != "default pool":
                row["mecanismo"] = "%d. %s" % (row["_step"], row["mecanismo"].split(". ", 1)[1])
        self.flows.sort(key=lambda f: (f["virtual_server"], f.get("_step") or 999))

    # -- protecao ------------------------------------------------------------
    def profile_types(self, v):
        cfg = self.cfg
        return {(cfg.profiles[p]["type"] if p in cfg.profiles else cfg.sec_profiles.get(p) or BUILTIN_PROFILES.get(base(p), base(p)))
                for p, _c in v["profiles"]}

    def fw_side(self, side):
        """Origem/destino de uma regra AFM em texto; '' = qualquer."""
        names = {"addresses": "", "ports": "porta ", "vlans": "VLAN ", "geo": "geo ", "fqdns": "", "zones": "zona "}
        parts = []
        for key, values in side:
            if not values:
                continue
            if key in ("address-lists", "port-lists"):
                for v in values:
                    inner = self.cfg.fw_expand(key, [v])
                    txt = ", ".join(inner[:8]) + (" +%d" % (len(inner) - 8) if len(inner) > 8 else "")
                    parts.append("%s%s [%s]" % ("portas " if key == "port-lists" else "lista ", short(v), txt or "conteudo nao encontrado"))
            else:
                parts.append(names.get(key, key + " ") + ", ".join(short(v) if key == "vlans" else v for v in values))
        return "; ".join(parts)

    def ipi_node(self, pname):
        p = self.cfg.ip_intel.get(pname) or {"action": "", "cats": [], "raw": ""}
        return self.g.node("ipi:" + pname, "ipi", "IP Intelligence\n%s" % short(pname), fields=[
            ["Politica", pname], ["Acao padrao", p["action"] or "nao consta na configuracao lida"],
            ["Categorias", "\n".join(p["cats"]) or "-"]], raw=p["raw"])

    def tls_node(self, vname, v, side):
        """No do TLS com o cliente ou com o servidor; None se o VS nao tem o perfil."""
        mine = []
        for p, _c in v["profiles"]:
            pi = self.cfg.profiles.get(p)
            if (pi["type"] if pi else BUILTIN_PROFILES.get(base(p))) == side:
                mine.append((p, pi or {"certs": [], "parent": "", "raw": ""}))
        if not mine:
            return None
        fields = []
        for p, pi in mine:
            fields += [["Perfil", p], ["Certificados", "\n".join(pi["certs"]) or "-"], ["Herda de", pi["parent"] or "-"]]
        return self.g.node("tls:%s:%s" % (side, vname), "tls", "%s\n%s" % (side, ", ".join(short(p) for p, _i in mine)), fields=fields,
                           raw="\n".join(pi["raw"] for _p, pi in mine if pi["raw"]))

    def afm_node(self, pname):
        """No da politica AFM; os detalhes trazem as regras em ordem."""
        nid = "afm:" + pname
        if nid in self.g.nodes:
            return nid
        pol = self.cfg.fw_policies.get(pname)
        if not pol:
            self.alerts.append("Politica AFM referenciada mas nao encontrada: %s" % pname)
            return self.g.node(nid, "missing", "AFM %s\n(nao encontrada)" % short(pname), fields=[["Referencia", pname]])
        rows, count = [], {}
        for r in self.cfg.fw_rules(pol):
            if r.get("missing"):
                self.alerts.append("Rule-list AFM nao encontrada: %s (politica %s)" % (r["list"], pname))
            act = r["action"] or "?"
            if r["status"] != "disabled":
                count[act] = count.get(act, 0) + 1
            rows.append({"name": r["name"], "action": act, "proto": r["proto"], "src": self.fw_side(r["src"]),
                         "dst": self.fw_side(r["dst"]), "log": r["log"], "off": r["status"] == "disabled",
                         "note": "; ".join(x for x in (
                             "rule-list %s nao encontrada" % short(r["list"]) if r.get("missing") else "",
                             "agenda " + short(r["schedule"]) if r["schedule"] else "",
                             "iRule " + short(r["irule"]) if r["irule"] else "", r["description"]) if x)})
        summary = ", ".join("%d %s" % (n, a) for a, n in count.items()) or "sem regras ativas"
        end = fw_catch_all(self.cfg.fw_rules(pol))
        return self.g.node(nid, "afm", "AFM %s\n%s" % (short(pname), summary),
                           fields=[["Politica AFM", pname], ["Regras ativas", summary],
                                   ["Se nenhuma regra casar", "nao ocorre: a regra '%s' (%s) pega todo o resto" % (end["name"], end["action"])
                                    if end else "segue para o proximo contexto e, no fim, para a acao padrao do BIG-IP "
                                                "(aceita no modo ADC, que e o padrao; bloqueia no modo firewall)"],
                                   ["Descricao", pol["description"] or "-"]], rules=rows, raw=pol["raw"])

    def waf_of(self, vname, v):
        """(coberturas, excecoes) do WAF: [(politica|'', condicao|'')], [texto]."""
        cover, holes, part = [], [], part_of(vname)
        for pname in v["policies"]:
            pol = self.cfg.policies.get(pname)
            if not pol:
                continue
            skipped = []
            for rule in pol["rules"]:
                acts = [policy_action(a) for a in rule["actions"]]
                cond = " E ".join(rule["conditions"])
                on = [t for k, t in acts if k == "waf"]
                cover += [(resolve(self.cfg.asm_policies, t, part), cond) for t in on]
                if any(k == "waf-off" for k, _ in acts):
                    holes.append("a regra '%s' da policy %s desliga o WAF (%s)" % (rule["name"], short(pname), cond or "sempre"))
                elif on:
                    if pol["strategy"] != "all-match":
                        holes += skipped
                    skipped = []
                elif cond and not any(k in ("redirect", "reject") for k, _ in acts):
                    skipped.append("a regra '%s' da policy %s vem antes e nao liga o WAF (%s)" % (rule["name"], short(pname), cond))
        for rname in v["rules"]:
            for f in self.cfg.irules.get(rname, {}).get("findings", []):
                where = "a iRule %s, linha %d," % (short(rname), f["line"])
                if f["kind"] == "waf":
                    dyn = f["target"][:1] in ("$", "[")
                    cover.append((resolve(self.cfg.asm_policies, f["target"], part) if f["target"] and not dyn else "", f["cond"]))
                elif f["kind"] == "waf-off":
                    holes.append("%s desliga o WAF (%s)" % (where, f["cond"] or "sempre"))
        return cover, holes

    def protect(self):
        """Camadas de protecao e pontos desprotegidos de cada virtual server."""
        cfg, g = self.cfg, self.g
        wafs = {n: self.waf_of(n, v) for n, v in cfg.virtuals.items()}
        rows = {}
        for f in self.flows:
            rows.setdefault(f["virtual_server"], []).append(f)
        senders, unknown = {}, set()
        for n, fs in rows.items():
            for f in fs:
                if f["acao"] == "virtual":
                    senders.setdefault(f["destino"][len("virtual "):], set()).add(n)
        for vname, v in sorted(cfg.virtuals.items()):
            vid, flows = "vs:" + vname, rows.get(vname, [])
            exposure = self.vs_up.get(vname, {}).get("exposure", "")
            direct = exposure == "IP publico direto"
            high = "alta" if direct or exposure.startswith("via NAT") else "media"
            layers, gaps = [], []

            types = self.profile_types(v)
            is_http = bool(types & {"http", "http2"})
            tls_in = "client-ssl" in types
            to_https = any(base(r) == "_sys_https_redirect" for r in v["rules"]) or any(
                f["acao"] == "redirect" and "https://" in f["destino"] and f["evento"] in ("", "HTTP_REQUEST")
                and (f["condicao"] == "-" or "sem condicao" in f["condicao"]) for f in flows)
            only_redirect = to_https and not any(
                f["acao"] in ("pool", "node", "virtual") and f["mecanismo"] != "default pool" for f in flows)

            # WAF
            cover, holes = wafs[vname]
            names = sorted(set(short(p) for p, _c in cover if p))
            chained = sorted(set(short(f["destino"][len("virtual "):]) for f in flows if f["acao"] == "virtual"
                                 and wafs.get(f["destino"][len("virtual "):], ([], []))[0]))
            fronts = sorted(short(s) for s in senders.get(vname, ()) if wafs[s][0])
            if cover:
                always = any(not c for _p, c in cover)
                txt = ", ".join(names) or "ligado por iRule"
                st = "ok"
                for p in sorted(set(p for p, _c in cover if p)):
                    ap = cfg.asm_policies.get(p)
                    if ap and ap["inactive"]:
                        st = "parcial"
                        gaps.append([high, "A politica WAF %s esta inativa." % short(p)])
                    elif ap and ap["mode"] == "disabled":
                        st = "parcial"
                        gaps.append([high, "O WAF %s esta em modo transparente: registra os ataques, mas nao bloqueia." % short(p)])
                    elif not ap or not ap["mode"]:
                        st = "verificar" if st == "ok" else st
                        txt += " (nao da para saber se %s bloqueia ou so registra: o modo nao consta na configuracao lida)" % short(p)
                        unknown.add(p)
                if not always:
                    st = "parcial"
                    gaps.append([high, "O WAF so atua quando: %s. O restante passa sem WAF." % " OU ".join(c for _p, c in cover)])
                if holes:
                    st = "parcial"
                    gaps += [[high, "Parte do trafego passa sem WAF: %s." % h] for h in holes]
                if "web-security (ASM)" not in types and "web-security" not in types:
                    st = "parcial"
                    gaps.append(["media", "Ha politica WAF, mas o perfil websecurity nao esta no VS; confira se o WAF esta realmente ativo."])
                layers.append(["WAF (ASM)", st, txt])
            elif only_redirect:
                layers.append(["WAF (ASM)", "na", "nao se aplica: o VS so redireciona para HTTPS"])
            elif not is_http:
                layers.append(["WAF (ASM)", "na", "nao se aplica: sem perfil HTTP, o F5 nao inspeciona a aplicacao"])
                if v["port"] == "443":
                    gaps.append([high, "HTTPS sem inspecao: sem perfil HTTP, o WAF nao pode atuar neste VS."])
            elif chained:
                layers.append(["WAF (ASM)", "parcial", "aplicado no VS de destino: " + ", ".join(chained)])
            else:
                note = " Ele recebe trafego de %s, que tem WAF, mas o acesso direto fica sem." % ", ".join(fronts) if fronts else ""
                layers.append(["WAF (ASM)", "falta", "modulo ASM nao provisionado" if cfg.provision.get("asm") == "none" else "nenhuma politica"])
                gaps.append([high, "Sem WAF: ataques a aplicacao web (SQL injection, XSS etc.) nao sao filtrados." + note])

            # AFM: global -> route domain -> virtual server
            rd = v["ip"].split("%")[1] if "%" in v["ip"] else cfg.partition_rd.get(part_of(vname), "0")
            rdc = cfg.route_domains.get(rd, {})
            ctxs = [("global", cfg.fw_global), ("route domain " + rd, rdc),
                    ("virtual server", {"enforced": v["fw_enforced"], "staged": v["fw_staged"], "ipi": v["ipi"]})]
            by_ip = [f for f in flows if f["acao"] == "reject" and "iRule" in f["mecanismo"]
                     and re.search(r"IP::(remote|client)_addr", f.get("_cond", ""))]
            also = " A iRule %s descarta parte do trafego por IP de origem, mas nao substitui a politica." % (
                ", ".join(sorted(set(short(f["objeto"]) for f in by_ip)))) if by_ip else ""
            afm = []
            for ctx, c in ctxs:
                for key, state in (("enforced", "aplicada"), ("staged", "staged, so registra")):
                    if c.get(key):
                        pname = resolve(cfg.fw_policies, c[key], part_of(vname))
                        nid = self.afm_node(pname)
                        g.edge(vid, nid, "AFM %s%s" % ({"virtual server": "do VS"}.get(ctx, ctx), "" if key == "enforced" else " (staged)"), "afm" if key == "enforced" else "staged")
                        afm.append({"id": nid, "ctx": ctx, "state": state, "enforced": key == "enforced", "policy": pname})
            active = [a for a in afm if a["enforced"] and a["policy"] in cfg.fw_policies]
            missing_ctx = ([] if cfg.has_global or cfg.has_base else ["global"]) + ([] if rd in cfg.route_domains else ["route domain " + rd])
            unseen = " (nao verificado: %s; %s)" % (" e ".join(missing_ctx), "o objeto nao consta na configuracao lida" if cfg.has_base
                                                    else "bigip_base.conf nao foi lido") if missing_ctx else ""
            no_afm = cfg.provision.get("afm") == "none"
            if not active:
                broken = [a for a in afm if a["enforced"]]
                if broken:
                    why = "a politica %s nao esta na configuracao lida" % ", ".join(short(a["policy"]) for a in broken)
                elif afm:
                    why = "politica so em staged"
                elif no_afm:
                    why = "modulo AFM nao provisionado"
                else:
                    why = "nenhuma politica no VS" + ("" if missing_ctx else ", no route domain %s nem no contexto global" % rd)
                unsure = bool(missing_ctx) and not no_afm and not afm
                layers.append(["Firewall (AFM)", "parcial" if afm else "verificar" if unsure else "falta", why + ("" if no_afm else unseen)])
                gaps.append(["alta" if direct else "media",
                             "Nao foi possivel conferir o AFM: %s." % why if broken
                             else "Politica AFM em staged: registra, mas nao bloqueia nada." if afm
                             else "Nao ha politica AFM no VS, mas nao foi possivel verificar o contexto %s: nao da para afirmar que nenhuma regra se aplica.%s"
                             % (" nem o ".join(missing_ctx), also) if unsure
                             else "Sem politica AFM: nenhuma regra de firewall do F5 se aplica a este VS (%s).%s" % (
                                 "modulo AFM nao provisionado" if no_afm else "verificados os contextos global, route domain %s e VS" % rd, also)])
            else:
                st, closed = "ok", False
                for a in active:
                    rules = cfg.fw_rules(cfg.fw_policies[a["policy"]])
                    end = fw_catch_all(rules)
                    if not any(r["status"] != "disabled" for r in rules):
                        st = "parcial"
                        gaps.append(["media", "A politica AFM %s nao tem regra ativa." % short(a["policy"])])
                    silent = [r["name"] for r in rules if r["action"] in ("drop", "reject") and not r["log"] and r["status"] != "disabled"]
                    if silent:
                        gaps.append(["baixa", "AFM %s bloqueia sem registrar log em: %s." % (short(a["policy"]), ", ".join(silent[:5])
                                     + (" +%d" % (len(silent) - 5) if len(silent) > 5 else ""))])
                    if end and end["action"] in ("drop", "reject"):
                        closed = True
                        break
                    if end:
                        st = "parcial"
                        gaps.append(["media", "A regra '%s' da politica AFM %s libera qualquer origem, porta e protocolo." % (end["name"], short(a["policy"]))])
                        if end["action"] == "accept-decisively":
                            closed = True
                            break
                if not closed:
                    st = "parcial"
                    gaps.append(["media", "O AFM nao tem regra final de bloqueio: o que nao casar com nenhuma regra segue a acao padrao "
                                          "do BIG-IP, que aceita no modo ADC (o padrao)."])
                layers.append(["Firewall (AFM)", st, ", ".join("%s (%s)" % (short(a["policy"]), a["ctx"]) for a in active) + unseen])

            if by_ip:
                layers.append(["Bloqueio por iRule", "parcial", "; ".join(
                    "%s (%s): %s quando %s" % (short(f["objeto"]), f["evento"], f["destino"], f["condicao"]) for f in by_ip)])

            # demais camadas
            ipi = [c.get("ipi") for _x, c in ctxs if c.get("ipi")]
            layers.append(["Reputacao de IP", "ok" if ipi else "verificar" if missing_ctx else "falta",
                           ", ".join(short(p) for p in ipi) or "nenhuma politica IP Intelligence" + (" no VS" + unseen if missing_ctx else "")])
            for kind, title in (("dos", "Protecao DoS"), ("bot", "Defesa contra bots")):
                have = [short(p) for p, _c in v["profiles"] if cfg.sec_profiles.get(p) == kind
                        or base(p) == {"dos": "dos", "bot": "bot-defense"}[kind]]
                if kind == "bot" and not is_http:
                    layers.append([title, "na", "nao se aplica: VS sem perfil HTTP"])
                else:
                    layers.append([title, "ok" if have else "falta", ", ".join(have) or "nenhum perfil no VS"])
            missing = [n for n, s, _t in layers if n in ("Reputacao de IP", "Protecao DoS", "Defesa contra bots") and s == "falta"]
            if missing and not only_redirect:
                gaps.append(["baixa", "Sem %s neste VS." % " nem ".join(m[0].lower() + m[1:] for m in missing)])

            if tls_in:
                clear = "server-ssl" not in types
                for p, _c in v["profiles"]:
                    if (cfg.profiles[p]["type"] if p in cfg.profiles else BUILTIN_PROFILES.get(base(p))) != "client-ssl":
                        continue
                    left, custom = cfg.old_tls(p)
                    if left:
                        gaps.append(["baixa" if custom else "media",
                                     "O perfil %s nao desabilita TLS %s%s. Confirme com um teste de conexao."
                                     % (short(p), " e ".join(left), "; se e aceito depende das cifras (%s)" % custom if custom else "")])
                layers.append(["Criptografia (TLS)", "parcial" if clear else "ok",
                               "cliente ate o F5; do F5 ao servidor segue sem TLS" if clear else "cliente ate o F5 e F5 ate o servidor"])
                if clear and any(f["acao"] in ("pool", "node") for f in flows):
                    gaps.append(["baixa", "O trafego do F5 ate os servidores nao e recriptografado pelo F5 (sem perfil server-ssl)."])
            elif only_redirect:
                layers.append(["Criptografia (TLS)", "ok", "redireciona para HTTPS"])
            elif is_http:
                layers.append(["Criptografia (TLS)", "falta", "HTTP sem criptografia"])
                gaps.append([high, "HTTP em claro: sem perfil client-ssl e sem redirecionamento geral para HTTPS."])
            else:
                layers.append(["Criptografia (TLS)", "na", "o F5 nao termina TLS neste VS"])
            if v["port"] == "0":
                gaps.append([high, "O VS aceita qualquer porta."])
            if afm or cover:
                layers.append(["Log de seguranca", "ok" if v["log_profiles"] else "falta",
                               ", ".join(short(p) for p in v["log_profiles"]) or "nenhum security log profile no VS"])
                if not v["log_profiles"]:
                    gaps.append(["baixa", "Sem security log profile: os eventos de WAF/AFM deste VS podem nao ser registrados."])

            gaps.sort(key=lambda x: ("alta", "media", "baixa").index(x[0]))
            g.nodes[vid]["info"]["protection"] = {"layers": layers, "gaps": gaps, "afm": afm}
            g.nodes[vid]["info"]["ipi"] = [[ctx, self.ipi_node(c["ipi"])] for ctx, c in ctxs if c.get("ipi")]
            for ctx, nid in g.nodes[vid]["info"]["ipi"]:
                g.edge(vid, nid, "IP Intelligence %s" % ctx, "afm")
        if unknown:
            self.alerts.append("Modo de bloqueio desconhecido em %d politica(s) WAF: %s. Use o qkview completo ou gere o waf.json "
                               "no F5 (README, secao 3.1)." % (len(unknown), ", ".join(sorted(short(p) for p in unknown))))

    def vs_fields(self, vname, v, up):
        cfg = self.cfg
        profs, certs = [], []
        for p, ctx in v["profiles"]:
            pi = cfg.profiles.get(p)
            ptype = pi["type"] if pi else SEC_PROFILE_LABELS.get(
                cfg.sec_profiles.get(p)) or BUILTIN_PROFILES.get(base(p), "padrao do sistema")
            profs.append("%s (%s%s)" % (short(p), ptype, "" if ctx == "all" else ", " + ctx))
            if pi and pi["type"] in ("client-ssl", "server-ssl"):
                for c in pi["certs"]:
                    certs.append("%s: %s" % (pi["type"], c))
        persist = []
        for p in v["persist"]:
            pi = cfg.persist.get(p)
            persist.append("%s (%s)" % (short(p), pi["type"] if pi else base(p)))
        snat = v["snat"] or "nenhum"
        if v["snat_pool"]:
            snat += " " + v["snat_pool"]
        fields = [["Virtual server", vname], ["Destino", "%s:%s" % (v["ip"], v["port"] or "*")],
                  ["Protocolo", v["protocol"] or "-"], ["Estado", "desabilitado" if v["disabled"] else "habilitado"],
                  ["Default pool", v["pool"] or "nenhum"],
                  ["LTM policies", "\n".join(v["policies"]) or "nenhuma"],
                  ["iRules (ordem no VS)", "\n".join(v["rules"]) or "nenhuma"],
                  ["Perfis", "\n".join(profs) or "-"],
                  ["Certificados", "\n".join(certs) or "-"],
                  ["Persistencia", "\n".join(persist) or "nenhuma"],
                  ["Fallback persist.", short(v["fallback_persist"]) if v["fallback_persist"] else "-"],
                  ["SNAT", snat],
                  ["VLANs", ("%s: %s" % (v["vlans_mode"], ", ".join(v["vlans"]))) if v["vlans"] else "todas"]]
        if v["source"] and v["source"] not in ("0.0.0.0/0", "::/0"):
            fields.append(["Origem permitida", v["source"]])
        if v["description"]:
            fields.append(["Descricao", v["description"]])
        fields.insert(4, ["Exposicao", up["exposure"] or "-"])
        if up["nat"]:
            fields.append(["NAT de entrada", "\n".join(sorted(set(up["nat"])))])
        if up["fqdn"]:
            fields.append(["FQDNs", "\n".join(sorted(set(up["fqdn"])))])
        return fields

    def map_upstream(self):
        g, cfg = self.g, self.cfg
        up = lambda vname: self.vs_up.setdefault(vname, {"nat": [], "fqdn": [], "exposure": ""})
        nat_hits = {}
        for i, r in enumerate(self.nats):
            mapped = [r["mappedip"]] + r.get("realservers", [])
            ext = "%s:%s" % (r["extip"] or "?", r["extport"] or "*")
            intn = "%s:%s" % (r["mappedip"] or "?", r["mappedport"] or "*")
            matched = []
            for vname, v in cfg.virtuals.items():
                if not any(ip_in(v["ip"], m) for m in mapped if m):
                    continue
                if r["portforward"] and not port_match(v["port"], r["mappedport"] or r["extport"]):
                    continue
                matched.append(vname)
            if not matched:
                self.alerts.append("NAT %s sem VS correspondente: %s (%s -> %s)" % (r["device"], r["name"], ext, intn))
                continue
            fid = "fw:%s:%s:%d" % (r["device"], r["name"], i)
            g.node(fid, "fw", "NAT %s · %s\n%s → %s" % (r["device"], r["name"], ext, intn),
                   fields=[["Dispositivo", r["device"]], ["Regra / objeto", r["name"]],
                           ["IP/porta externa", ext], ["IP/porta interna", intn],
                           ["Tipo", "port forward" if r["portforward"] else "NAT estatico (todas as portas)"],
                           ["Interface / zona", r.get("extintf") or "-"],
                           ["Comentario", r.get("comment") or "-"]])
            nat_hits[fid] = r
            for vname in matched:
                g.edge(fid, "vs:" + vname, "NAT %s→%s" % (r["extport"] or "*", r["mappedport"] or "*"), "up")
                up(vname)["nat"].append("%s %s (%s)" % (r["device"], r["name"], ext))
                up(vname).setdefault("devices", set()).add(r["device"])

        # exposicao de cada VS
        for vname, v in cfg.virtuals.items():
            u = up(vname)
            if u["nat"]:
                u["exposure"] = "via NAT (%s)" % ", ".join(sorted(u.get("devices", ())))
            elif is_public(v["ip"]) or cfg.anon and any(ipaddress.ip_address(strip_rd(v["ip"])) in n for n in ANON_NETS if is_ip(v["ip"]) and ":" not in v["ip"]):
                u["exposure"] = "IP publico direto"
                g.node("internet", "internet", "Internet", fields=[["Exposicao", "VS com IP publico, sem NAT na frente"]])
                g.edge("internet", "vs:" + vname, "IP publico direto", "up")
            else:
                u["exposure"] = "interno" if self.nats else "IP privado (NAT nao informado)"
                if self.nats and not v["disabled"]:
                    self.alerts.append("VS com IP privado sem NAT de entrada mapeado (interno?): %s" % vname)

        unmatched = 0
        for fqdn, info in sorted(self.fqdns.items()):
            hit = False
            for fid, r in nat_hits.items():
                if any(ip_in(ip, r["extip"]) for ip in info["ips"]):
                    hit = True
                    self._fqdn_node(fqdn, info)
                    g.edge("fqdn:" + fqdn, fid, "DNS", "up")
                    for e in g.edges:
                        if e["source"] == fid and e["target"].startswith("vs:"):
                            up(e["target"][3:])["fqdn"].append(fqdn)
            for vname, v in cfg.virtuals.items():
                if any(ip == strip_rd(v["ip"]) for ip in info["ips"]):
                    hit = True
                    self._fqdn_node(fqdn, info)
                    g.edge("fqdn:" + fqdn, "vs:" + vname, "DNS direto", "up")
                    up(vname)["fqdn"].append(fqdn)
            if not hit:
                unmatched += 1
        if self.fqdns and unmatched:
            self.alerts.append("%d FQDN(s) nao apontam para nenhum NAT/VS mapeado" % unmatched)

    def _fqdn_node(self, fqdn, info):
        fields = [["FQDN", fqdn], ["IPs", ", ".join(sorted(info["ips"])) or "-"]]
        if info.get("cname"):
            fields.append(["CNAME", info["cname"]])
        if info.get("external"):
            fields.append(["CNAME externo", info["external"]])
        self.g.node("fqdn:" + fqdn, "fqdn", fqdn, fields=fields)


# ---------------------------------------------------------------------------
# Saidas
# ---------------------------------------------------------------------------

LIBS = ("cytoscape.min.js", "dagre.min.js", "cytoscape-dagre.js")


def libs_html(libs_dir=None):
    """Bibliotecas JS embutidas no HTML, da pasta libs/ que acompanha o script (ou de --libs)."""
    where, parts = Path(libs_dir) if libs_dir else Path(__file__).resolve().parent / "libs", []
    for fname in LIBS:
        f = where / fname
        if not f.exists():
            sys.exit("biblioteca %s nao encontrada em %s. Mantenha a pasta libs/ do repositorio ao lado do f5flow.py ou use --libs DIR." % (fname, where))
        parts.append("<script>%s</script>" % f.read_text(encoding="utf-8").replace("</script", "<\\/script"))
    return "\n".join(parts)


HTML_TEMPLATE = r"""<!doctype html>
<html lang="pt-br">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
__LIBS__
<style>
*{box-sizing:border-box}
body{margin:0;font:13px/1.4 system-ui,"Segoe UI",Roboto,sans-serif;color:#1f2328;background:#fff;display:grid;grid-template-columns:300px 1fr 400px;height:100vh;overflow:hidden}
#side{border-right:1px solid #ddd;display:flex;flex-direction:column;min-height:0}
#side header{padding:12px;border-bottom:1px solid #eee}
h1{font-size:15px;margin:0 0 4px}
.meta{color:#666;font-size:12px}
#search{width:100%;padding:6px 8px;margin-top:8px;border:1px solid #ccc;border-radius:6px;font:inherit}
#search:focus{outline:none;border-color:#1a73e8}
.opts{display:flex;flex-wrap:wrap;gap:6px 12px;margin-top:8px;font-size:12px;align-items:center}
#list{overflow:auto;flex:1;padding:4px 0;min-height:0}
.vs{padding:6px 12px;cursor:pointer;border-left:3px solid transparent}
.vs:hover{background:#f5f7fa}
.vs.active{background:#e8f0fe;border-left-color:#1a73e8}
.vs .n{font-weight:600;word-break:break-all}
.vs .d{color:#666;font-size:11.5px;word-break:break-all}
.tag{display:inline-block;font-size:10.5px;padding:0 6px;border-radius:8px;margin:2px 4px 0 0;background:#eceff1;color:#455a64}
.tag.ok{background:#e5f6e6;color:#1b5e20}
.tag.parcial,.tag.verificar,.tag.media{background:#fff3cd;color:#7a5200}
.tag.falta,.tag.alta{background:#fde7e7;color:#a01818}
#det h3{font-size:12.5px;margin:14px 0 4px}
#det ol.steps{margin:0;padding-left:22px}
#det ol.steps li{margin-bottom:3px;word-break:break-word}
#det ul.gaps{margin:0;padding:0;list-style:none}
#det ul.gaps li{padding:5px 0;border-bottom:1px solid #eee}
#det table.rules td:first-child{white-space:normal;width:auto;color:inherit}
#det tr.off{opacity:.5;text-decoration:line-through}
#ident{margin:0 0 6px}
#ident b{word-break:break-all}
#cmp{position:absolute;inset:0;overflow:auto;background:#fff;padding:16px 20px;display:none;z-index:5}
#cmp.on{display:block}
#cmp h2{font-size:16px}#cmp h3{font-size:14px;margin:20px 0 6px}
#cmp table{border-collapse:collapse;width:100%;font-size:12px;margin:6px 0}
#cmp td,#cmp th{border:1px solid #e5e7eb;padding:5px 7px;vertical-align:top;text-align:left;word-break:break-word}
#cmp table.dif td{width:50%;font:11.5px/1.45 ui-monospace,Consolas,monospace;white-space:pre-wrap}
.st{display:inline-block;font-size:10.5px;padding:0 6px;border-radius:8px;margin:2px 4px 0 0;font-weight:600}
.st.igual{background:#e5f6e6;color:#1b5e20}.st.ip{background:#eceff1;color:#455a64;font-weight:400}.st.dif{background:#ffe0b2;color:#8a3c00}
.st.dup{background:#c62828;color:#fff}
#cmp .box{border:1px solid #d0d7de;border-radius:8px;padding:10px 14px;margin:12px 0;font-size:13px}
#cmp .box.bad{border-color:#c62828;background:#fff5f5}
.st.soA,.st.soB{background:#eadcf8;color:#5b1a8b}
#duo{display:none;flex:1;min-height:0;grid-template-columns:1fr 1fr}
#duo.on{display:grid}
#duo.tb{grid-template-columns:1fr;grid-template-rows:1fr 1fr}
#duo section{display:flex;flex-direction:column;min-width:0;min-height:0}
#duo section+section{border-left:2px solid #ccc}
#duo.tb section+section{border-left:0;border-top:2px solid #ccc}
#duo .cap{padding:4px 10px;background:#f5f7fa;border-bottom:1px solid #ddd;font-size:12px}
#duo .cv{position:relative;flex:1;min-height:0}
#duo .no{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;color:#888;font-size:14px;z-index:2;pointer-events:none}
#modes{display:none;gap:0}#modes.on{display:flex}
#modes button{border-radius:0;margin-left:-1px}#modes button.on{background:#1a73e8;border-color:#1a73e8;color:#fff}
#det table.dif{table-layout:fixed}
#det table.dif td,#det table.dif td:first-child{width:50%;white-space:pre-wrap;color:inherit;font:11px/1.4 ui-monospace,Consolas,monospace;border:1px solid #e5e7eb;overflow-wrap:anywhere}
#det table.lado td,#det table.lado td:first-child{white-space:normal;width:auto;color:inherit}
#det table.lado{table-layout:fixed}
#det table.lado td:first-child{width:24%;overflow-wrap:break-word}
#det tr.mud td{background:#fff6ea}
.vs.off .n{color:#999;text-decoration:line-through}
#alerts{border-top:1px solid #eee;max-height:32%;overflow:auto;padding:8px 12px;font-size:12px}
#alerts ul{margin:0;padding-left:16px}
#alerts li{margin-bottom:3px;word-break:break-all}
h2{font-size:13px;margin:4px 0 6px}
#main{position:relative;min-width:0;min-height:0;display:flex;flex-direction:column}
#cy{position:relative;flex:1;min-height:0}
#toolbar{padding:8px;display:flex;gap:6px;flex-wrap:wrap}
button{font:inherit;padding:5px 10px;border:1px solid #ccc;background:#fff;border-radius:6px;cursor:pointer}
button:hover{background:#f2f2f2}
#legend{border-top:1px solid #eee;padding:6px 8px;font-size:11px;display:flex;flex-wrap:wrap;gap:4px 10px}
#legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px;vertical-align:-1px;border:1px solid}
#det{border-left:1px solid #ddd;overflow:auto;padding:12px}
#det table{border-collapse:collapse;width:100%;font-size:12px;margin:8px 0}
#det td{border-bottom:1px solid #eee;padding:4px;vertical-align:top;word-break:break-word}
#det td:first-child{color:#666;white-space:nowrap;width:1%;padding-right:10px}
pre{background:#f6f8fa;border:1px solid #e5e7eb;border-radius:6px;padding:8px 0;font:11.5px/1.45 ui-monospace,Consolas,monospace;overflow:auto;margin:6px 0}
pre .L{display:block;white-space:pre;padding:0 8px;min-height:1.45em}
pre .L.hl{background:#fff3b0}
pre .ln{color:#999;user-select:none;display:inline-block;width:3em}
pre.raw{padding:8px;white-space:pre}
summary{cursor:pointer;color:#1a73e8;margin-top:8px}
#empty{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;color:#888;pointer-events:none}
a{color:#1a73e8}
</style>
</head>
<body>
<aside id="side">
  <header>
    <h1>__TITLE__</h1>
    <div class="meta" id="ident"></div>
    <div class="meta" id="meta"></div>
    <input id="search" placeholder="Filtrar por nome, IP, FQDN ou NAT">
    <div class="opts">
      <label><input type="checkbox" id="optMembers" checked> Membros</label>
      <label><input type="checkbox" id="optUp" checked> Entrada (DNS/NAT)</label>
      <label>Direcao <select id="optDir"><option value="LR">esq. &rarr; dir.</option><option value="TB">cima &darr; baixo</option></select></label>
    </div>
  </header>
  <div class="opts" id="cmpFilter" style="display:none;padding:0 12px 6px">Mostrar <select id="optSt"><option value="">todos</option><option value="x">com diferenca</option><option value="dup">com IP repetido</option><option value="dif">diferentes</option><option value="so">so em um equipamento</option><option value="igual">iguais</option></select></div>
  <div id="list"></div>
  <div id="alerts"></div>
</aside>
<main id="main">
  <div id="toolbar">
    <button id="btnAll" title="Mostra todos os virtual servers de uma vez">Ver todos</button>
    <button id="btnFit">Ajustar</button>
    <button id="btnPng">Exportar PNG</button>
    <div id="modes"><button data-mode="resumo">Resumo</button><button data-mode="lado">Lado a lado</button><button data-mode="a">So o A</button><button data-mode="b">So o B</button></div>
  </div>
  <div id="cy"></div>
  <div id="duo">
    <section><div class="cap" id="capL"></div><div class="cv"><div id="cyL" style="position:absolute;inset:0"></div><div class="no" id="noL"></div></div></section>
    <section><div class="cap" id="capR"></div><div class="cv"><div id="cyR" style="position:absolute;inset:0"></div><div class="no" id="noR"></div></div></section>
  </div>
  <div id="cmp"></div>
  <div id="empty">Selecione um virtual server a esquerda</div>
  <div id="legend"></div>
</main>
<aside id="det"><h2>Detalhes</h2><p class="meta">Clique em um elemento do fluxo para ver a configuracao.</p></aside>
<script>const DATA = __DATA__;</script>
<script>
(function () {
  if (window.cytoscapeDagre) cytoscape.use(cytoscapeDagre);
  const $ = s => document.querySelector(s);
  const esc = s => String(s == null ? '' : s).replace(/[&<>"]/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;'}[c]));
  // um indice por equipamento; use() escolhe qual deles as funcoes abaixo consultam
  const index = d => {
    const N = new Map(d.nodes.map(n => [n.id, n])), OUT = new Map(), IN = new Map();
    d.edges.forEach((e, i) => {
      e.id = 'e' + i;
      if (!OUT.has(e.source)) OUT.set(e.source, []);
      if (!IN.has(e.target)) IN.set(e.target, []);
      OUT.get(e.source).push(e);
      IN.get(e.target).push(e);
    });
    return {data: d, N: N, OUT: OUT, IN: IN};
  };
  const CMP = DATA.compare, DEV = {a: index(DATA), b: DATA.other ? index(DATA.other) : null};
  let D, N, OUT, IN;
  const use = k => { D = DEV[k].data; N = DEV[k].N; OUT = DEV[k].OUT; IN = DEV[k].IN; };
  use('a');
  const TYPES = {
    fqdn: ['FQDN', '#efe7ff', '#7c4dff', 'round-rectangle'],
    internet: ['Internet', '#eceff1', '#455a64', 'ellipse'],
    fw: ['NAT / firewall', '#fff1e0', '#ef6c00', 'round-hexagon'],
    vs: ['Virtual server', '#e3efff', '#1a73e8', 'round-rectangle'],
    policy: ['LTM policy', '#e0f5f1', '#00897b', 'round-rectangle'],
    irule: ['iRule', '#f1e8fb', '#8e24aa', 'round-rectangle'],
    cond: ['Condicao', '#fff8d6', '#c9a400', 'round-diamond'],
    pool: ['Pool', '#e5f6e6', '#2e7d32', 'barrel'],
    member: ['Membro', '#f4fbf4', '#66bb6a', 'round-rectangle'],
    node: ['Node direto', '#eef7ee', '#43a047', 'ellipse'],
    afm: ['Politica AFM', '#e0f7fa', '#00838f', 'round-hexagon'],
    waf: ['Politica WAF', '#fde7e7', '#c62828', 'round-pentagon'],
    redirect: ['Redirect / resposta', '#fdecef', '#d81b60', 'round-tag'],
    reject: ['Reject / drop', '#fbe9e7', '#b71c1c', 'round-octagon'],
    tls: ['TLS', '#e8eaf6', '#3949ab', 'round-rectangle'],
    ipi: ['Reputacao de IP', '#e0f2f1', '#00695c', 'round-hexagon'],
    wafon: ['Liga / desliga WAF', '#fff5f5', '#e57373', 'round-rectangle'],
    rewrite: ['Altera a mensagem', '#fff8e1', '#ff8f00', 'round-rectangle'],
    balance: ['Balanceamento', '#d7f0d9', '#1b5e20', 'round-rectangle'],
    dynamic: ['Destino dinamico', '#f5f5f5', '#757575', 'round-rectangle'],
    missing: ['Nao encontrado', '#fafafa', '#9e9e9e', 'round-rectangle']
  };
  const style = [
    {selector: 'node', style: {
      'label': 'data(label)', 'text-wrap': 'wrap', 'text-valign': 'center', 'text-halign': 'center',
      'font-size': 11, 'font-family': 'system-ui, Segoe UI, sans-serif', 'color': '#1f2328',
      'width': 'data(w)', 'height': 'data(h)', 'border-width': 1.5, 'shape': 'round-rectangle',
      'background-color': '#fff', 'border-color': '#999'}},
    ...Object.entries(TYPES).map(([t, v]) => ({selector: 'node[type = "' + t + '"]', style: {'background-color': v[1], 'border-color': v[2], 'shape': v[3]}})),
    {selector: 'node[type = "vs"]', style: {'font-weight': 'bold', 'border-width': 2.5}},
    {selector: 'node[type = "missing"], node[type = "dynamic"]', style: {'border-style': 'dashed'}},
    {selector: 'edge', style: {
      'curve-style': 'bezier', 'target-arrow-shape': 'triangle', 'width': 1.4,
      'line-color': '#9aa4ae', 'target-arrow-color': '#9aa4ae', 'label': 'data(label)',
      'text-wrap': 'wrap', 'font-size': 9.5, 'color': '#333', 'text-background-color': '#fff',
      'text-background-opacity': 0.92, 'text-background-padding': 2}},
    {selector: 'edge[kind = "default"]', style: {'line-style': 'dashed', 'line-color': '#2e7d32', 'target-arrow-color': '#2e7d32'}},
    {selector: 'edge[kind = "virtual"]', style: {'line-color': '#8e24aa', 'target-arrow-color': '#8e24aa'}},
    {selector: 'edge[kind = "up"]', style: {'line-color': '#ef6c00', 'target-arrow-color': '#ef6c00'}},
    {selector: 'edge[kind = "afm"], edge[kind = "staged"]', style: {'line-color': '#00838f', 'target-arrow-color': '#00838f'}},
    {selector: 'edge[kind = "staged"]', style: {'line-style': 'dashed'}},
    {selector: 'edge[kind = "seq"]', style: {'width': 3.5, 'line-color': '#1a73e8', 'target-arrow-color': '#1a73e8', 'arrow-scale': 1.3}},
    ...[['dup', '#e53935'], ['dif', '#fb8c00'], ['so', '#8e24aa']].map(v => ({selector: 'node[st = "' + v[0] + '"]', style: {'underlay-color': v[1], 'underlay-opacity': 0.38, 'underlay-padding': 9}})),
    {selector: '.faded', style: {'opacity': 0.18}}
  ];
  const canvas = sel => cytoscape({container: $(sel), style: style, autounselectify: true, wheelSensitivity: 0.25, minZoom: 0.03, maxZoom: 3});
  const cy = canvas('#cy');
  let duo = null;
  let current = null, mode = CMP ? 'resumo' : 'a';
  const isUp = t => t === 'fw' || t === 'fqdn' || t === 'internet';
  const opts = () => ({members: $('#optMembers').checked, up: $('#optUp').checked, dir: $('#optDir').value});

  function collect(starts, o) {
    const startSet = new Set(starts), keep = new Set(starts), edges = new Map(), q = starts.slice();
    const allowed = id => {
      const t = N.get(id).type;
      if (!o.members && t === 'member') return false;
      if (!o.up && isUp(t)) return false;
      return true;
    };
    while (q.length) {
      const id = q.shift();
      if (N.get(id).type === 'vs' && !startSet.has(id)) continue;
      // AFM primeiro: e avaliado antes das policies e fica no topo do desenho
      const outs = (OUT.get(id) || []).slice().sort((a, b) => (N.get(b.target).type === 'afm') - (N.get(a.target).type === 'afm'));
      for (const e of outs) {
        if (!allowed(e.target)) continue;
        edges.set(e.id, e);
        if (!keep.has(e.target)) { keep.add(e.target); q.push(e.target); }
      }
    }
    if (o.up) for (const id of starts) {
      for (const e of IN.get(id) || []) {
        const s = N.get(e.source);
        if (!isUp(s.type)) continue;
        edges.set(e.id, e); keep.add(e.source);
        for (const e2 of IN.get(e.source) || []) {
          if (N.get(e2.source).type === 'fqdn') { edges.set(e2.id, e2); keep.add(e2.source); }
        }
      }
    }
    return {nodes: Array.from(keep, id => N.get(id)), edges: Array.from(edges.values())};
  }

  // Fluxo de um VS: passos em sequencia, cada um com seus ramos (condicao -> destino -> membros).
  function flowTree(id, o) {
    const seen = new Set();
    let k = 0;
    const mk = (ref, over) => Object.assign({id: 'v' + (k++), ref: ref, kids: []}, N.get(ref), {id: 'v' + k}, over);
    const target = (ref, label) => {
      const t = Object.assign(mk(ref), {elabel: label, ekind: N.get(ref).type === 'vs' ? 'virtual' : ''});
      const again = seen.has(ref);
      seen.add(ref);
      if (t.type === 'vs') return t;
      for (const e of OUT.get(ref) || []) {
        const m = N.get(e.target);
        if (m.type === 'member' && o.members && !again) t.kids.push(Object.assign(mk(e.target), {elabel: ''}));
        if (t.type === 'dynamic' && m.type === 'pool') t.kids.push(target(e.target, e.label));
      }
      if (again && t.type === 'pool' && o.members) t.label += '\n(membros ja mostrados)', t.h += 14, t.w = Math.max(t.w, 170);
      return t;
    };
    const vs = mk(id);
    const steps = vs.info.steps.map(s => {
      const st = mk(s.node, {label: s.label, w: s.w, h: s.h, type: s.type, event: s.event, title: s.title});
      const conds = new Map();
      s.branches.forEach(b => {
        let parent = st;
        if (b.cond) {
          if (!conds.has(b.cond)) { conds.set(b.cond, Object.assign(mk(b.cond), {elabel: b.label || ''})); st.kids.push(conds.get(b.cond)); }
          parent = conds.get(b.cond);
        }
        b.targets.forEach(t => parent.kids.push(t[2] ? mk(t[0], Object.assign({elabel: t[1]}, t[2])) : target(t[0], t[1])));
      });
      st.ends = s.ends;
      return st;
    });
    return {vs: vs, steps: steps};
  }

  // o que segue pela seta principal depois de um passo com ramos que encerram
  const SEQ = {'': '', some: 'so segue quem nao\ncaiu em FIM', all: 'requisicao encerrada: so as\niRules restantes ainda rodam'};

  const GAP = 16, STEP = 62;
  const axis = o => {
    const lr = o.dir === 'LR';
    return {lr: lr, deep: n => lr ? n.w : n.h, side: n => lr ? n.h : n.w, COL: lr ? 95 : 60};  // eixo da profundidade / do empilhamento
  };
  // Posiciona n e seus ramos a partir de top; sem 'out', so mede.
  function place(n, d, top, first, ax, colX, out) {
    let y = top;
    const pos = [];
    n.kids.forEach(c => { const r = place(c, d + 1, y, false, ax, colX, out); pos.push(r.c); y = r.end + GAP; });
    const end = Math.max(y - GAP, top + ax.side(n));
    const c = first || !pos.length ? top + ax.side(n) / 2 : Math.max(top + ax.side(n) / 2, (pos[0] + pos[pos.length - 1]) / 2);
    if (out) { out.node(n, colX[d], c); n.kids.forEach(ch => out.edge(n.id, ch.id, ch.elabel, ch.ekind)); }
    return {c: c, end: Math.max(end, c + ax.side(n) / 2)};
  }

  // Linhas de passos de um ou dois fluxos: mesma altura e mesmas colunas para os dois lados.
  function gridFor(rows, o) {
    const ax = axis(o), colW = [], colX = [], tops = [];
    const measure = (n, d) => { colW[d] = Math.max(colW[d] || 0, ax.deep(n)); n.kids.forEach(c => measure(c, d + 1)); };
    rows.forEach(r => r.forEach(s => s && measure(s, 0)));
    let x = 0, y = 0;
    colW.forEach((w, d) => { colX[d] = x + w / 2; x += w + ax.COL; });
    rows.forEach((r, i) => {
      tops[i] = y;
      y = Math.max.apply(null, r.map(s => s ? place(s, 0, y, true, ax, colX).end : 0)) + STEP;
    });
    return {ax: ax, colX: colX, tops: tops};
  }

  function drawFlow(cv, id, t, steps, grid, o) {
    const ax = grid.ax, lr = ax.lr, els = [];
    const out = {
      node: (n, dx, sy) => els.push({group: 'nodes', data: {id: n.id, ref: n.ref, label: n.label, type: n.type, w: n.w, h: n.h, st: n.st || ''}, position: lr ? {x: dx, y: sy} : {x: sy, y: dx}}),
      edge: (a, b, label, kind) => els.push({group: 'edges', data: {id: 'ed' + els.length, source: a, target: b, label: label || '', kind: kind || ''}})
    };
    let y0 = 0, prev = null;
    steps.forEach((s, i) => {
      if (!s) return;
      const r = place(s, 0, grid.tops[i], true, ax, grid.colX, out);
      if (prev) out.edge(prev.id, s.id, SEQ[prev.ends], 'seq'); else y0 = r.c;
      prev = s;
    });
    const firstStep = steps.find(s => s);
    let vx = firstStep ? -(ax.COL + ax.deep(t.vs) / 2) : 0;
    out.node(t.vs, vx, y0);
    if (firstStep) out.edge(t.vs.id, firstStep.id, '', 'seq');
    if (o.up) {
      let level = [[id, t.vs.id]], half = ax.deep(t.vs) / 2;
      const made = new Map([[id, t.vs.id]]);
      for (let l = 0; l < 2 && level.length; l++) {
        const next = [], links = [];
        level.forEach(p => (IN.get(p[0]) || []).forEach(e => {
          const s = N.get(e.source);
          if (!isUp(s.type) || (l && s.type !== 'fqdn')) return;
          if (!made.has(s.id)) { made.set(s.id, 'up' + made.size); next.push(s); }
          links.push([made.get(s.id), p[1], e.label]);
        }));
        if (!next.length) break;
        const wide = Math.max.apply(null, next.map(ax.deep)), total = next.reduce((a, n) => a + ax.side(n) + GAP, -GAP);
        vx -= half + ax.COL + wide / 2; half = wide / 2;
        let u = y0 - total / 2;
        next.forEach(n => { out.node(Object.assign({}, n, {id: made.get(n.id), ref: n.id}), vx, u + ax.side(n) / 2); u += ax.side(n) + GAP; });
        links.forEach(k => out.edge(k[0], k[1], k[2], 'up'));
        level = next.map(n => [n.id, made.get(n.id)]);
      }
    }
    cv.elements().remove();
    cv.add(els);
    cv.layout({name: 'preset', fit: true, padding: 30}).run();
  }

  function renderFlow(id, o) {
    const t = flowTree(id, o);
    $('#empty').style.display = 'none';
    drawFlow(cy, id, t, t.steps, gridFor(t.steps.map(s => [s]), o), o);
  }

  // ---- comparacao lado a lado ----
  const RE_IP = /(?:\d{1,3}\.){3}\d{1,3}(?:%\d+)?/g;
  const anyIp = t => t.replace(RE_IP, '<IP>');
  const plain = n => n.type + '|' + n.label.replace(/^\d+\. /, '').replace(/passo \d+/, '').replace(/\s+/g, '');
  const noIp = n => anyIp(plain(n));
  const worst = (a, b) => ['', 'ip', 'dif', 'so'].indexOf(a) > ['', 'ip', 'dif', 'so'].indexOf(b) ? a : b;
  const objOf = ref => CMP && CMP.objects[CMP.nodes[ref]];
  const all = (n, st) => { n.st = st; n.kids.forEach(c => all(c, st)); };
  function markPair(a, b) {
    let st = plain(a) === plain(b) ? '' : noIp(a) === noIp(b) ? 'ip' : 'dif';
    const ob = a.ref === b.ref && objOf(a.ref);
    if (ob) st = worst(st, {dif: 'dif', ip: 'ip'}[ob.status] || '');
    a.st = b.st = st;
    const left = a.kids.slice(), right = b.kids.slice();
    [(x, y) => plain(x) === plain(y) && noIpDeep(x) === noIpDeep(y), (x, y) => plain(x) === plain(y), (x, y) => noIp(x) === noIp(y), (x, y) => x.type === y.type && x.ref === y.ref,
      (x, y) => x.type === y.type && x.type !== 'member'].forEach(same => {
      left.slice().forEach(x => {
        const y = right.find(z => same(x, z));
        if (y) { markPair(x, y); left.splice(left.indexOf(x), 1); right.splice(right.indexOf(y), 1); }
      });
    });
    left.concat(right).forEach(n => all(n, 'so'));
  }
  const noIpDeep = n => noIp(n) + '(' + n.kids.map(noIpDeep).join() + ')';

  // Alinha os passos dos dois fluxos (maior sequencia comum) e marca o que difere.
  function alignSteps(A, B) {
    const key = s => s.event + (/^(iRule|LTM policy) /.test(s.title) ? '|' + s.title : ''), rows = [];
    const L = Array.from({length: A.length + 1}, () => new Array(B.length + 1).fill(0));
    for (let i = A.length - 1; i >= 0; i--) for (let j = B.length - 1; j >= 0; j--)
      L[i][j] = key(A[i]) === key(B[j]) ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
    let i = 0, j = 0;
    while (i < A.length || j < B.length) {
      if (i < A.length && j < B.length && key(A[i]) === key(B[j])) { markPair(A[i], B[j]); rows.push([A[i++], B[j++]]); }
      else if (j >= B.length || (i < A.length && L[i + 1][j] >= L[i][j + 1])) rows.push([A[i++], null]);
      else rows.push([null, B[j++]]);
    }
    rows.forEach(r => {  // sem par na mesma posicao: ou mudou de ordem, ou so existe em um lado
      const s = r[0] || r[1];
      if (r[0] && r[1]) return;
      const moved = rows.some(q => q !== r && !(q[0] && q[1]) && (r[0] ? q[1] : q[0]) && key(r[0] ? q[1] : q[0]) === key(s));
      all(s, moved ? 'dif' : 'so');
    });
    return rows;
  }

  // IPs que nao podem estar nos dois F5; dupOf devolve os de um VS
  const DUPS = CMP ? CMP.repeated.filter(r => r.level) : [];
  const dupOf = id => DUPS.filter(r => r.vs.includes(id));
  const dupTag = id => dupOf(id).length ? '<span class="st dup">IP repetido</span>' : '';
  const dupRow = r => '<tr><td><b>' + esc(r.ip) + '</b><br>' + tag(r.level, r.level) + '</td><td>' + esc(r.a.join('\n')).replace(/\n/g, '<br>') + '</td><td>' + esc(r.b.join('\n')).replace(/\n/g, '<br>') + '</td><td>' + esc(r.note) + '</td></tr>';
  const inDev = (k, id) => DEV[k].data.vsList.find(v => v.id === id);
  // mesmo IP:porta com outro nome no outro equipamento
  const twin = (k, id) => { const v = inDev(k, id); return v && DEV[k === 'a' ? 'b' : 'a'].data.vsList.find(w => w.dest === v.dest && w.id !== id); };
  const twinText = (k, id) => { const w = twin(k, id); return w ? 'mesmo IP e porta de ' + w.name + ', em ' + (k === 'a' ? 'B' : 'A') : ''; };
  function renderDuo(id, o) {
    if (!duo) {
      duo = {a: canvas('#cyL'), b: canvas('#cyR')};
      let busy = false;  // mover ou aproximar um lado acompanha o outro
      const follow = (x, y) => x.on('pan zoom', () => {
        if (busy) return;
        busy = true; y.viewport({zoom: x.zoom(), pan: x.pan()}); busy = false;
      });
      follow(duo.a, duo.b); follow(duo.b, duo.a);
      ['a', 'b'].forEach(k => {
        duo[k].on('tap', 'node', ev => { use(k); showDetails(ev.target.data('ref')); });
        duo[k].on('tap', ev => { if (ev.target === duo[k]) $('#det').innerHTML = vsCompareHtml(current); });
      });
    }
    const t = {}, has = {};
    $('#duo').classList.toggle('tb', o.dir === 'TB');  // fluxo na horizontal: um equipamento sobre o outro
    ['a', 'b'].forEach(k => {
      const v = inDev(k, id), side = k === 'a' ? 'L' : 'R', host = DEV[k].data.meta.ident;
      has[k] = !!v;
      $('#cap' + side).innerHTML = '<b>' + k.toUpperCase() + '</b> \u00b7 ' + esc(/^nao informado/.test(host[0][1]) ? host[3][1] : host[0][1]) + (v ? ' \u00b7 ' + esc(v.dest) + (v.disabled ? ' (desabilitado)' : '') + ' ' + dupTag(id) : '');
      $('#no' + side).textContent = v ? '' : 'Este VS nao existe no equipamento ' + k.toUpperCase() + (twin(k === 'a' ? 'b' : 'a', id) ? ' (' + twinText(k === 'a' ? 'b' : 'a', id) + ')' : '');
      use(k);
      t[k] = v ? flowTree(id, o) : null;
      duo[k].elements().remove();
    });
    if (has.a && has.b) { const vs = [t.a.vs, t.b.vs]; vs[0].kids = []; vs[1].kids = []; markPair(vs[0], vs[1]); }
    if (dupOf(id).length) ['a', 'b'].forEach(k => { if (t[k]) t[k].vs.st = 'dup'; });
    const rows = has.a && has.b ? alignSteps(t.a.steps, t.b.steps) : (t.a || t.b).steps.map(s => has.a ? [s, null] : [null, s]);
    const grid = gridFor(rows, o);
    ['a', 'b'].forEach((k, i) => {
      duo[k].resize();
      if (!has[k]) return;
      use(k);
      drawFlow(duo[k], id, t[k], rows.map(r => r[i]), grid, o);
    });
    fitDuo();
    use('a');
  }

  // enquadra os dois desenhos com o mesmo zoom e o mesmo ponto de origem
  function fitDuo() {
    const bbs = ['a', 'b'].filter(k => duo[k].elements().length).map(k => duo[k].elements().boundingBox());
    const x1 = Math.min.apply(null, bbs.map(b => b.x1)), x2 = Math.max.apply(null, bbs.map(b => b.x2));
    const y1 = Math.min.apply(null, bbs.map(b => b.y1)), y2 = Math.max.apply(null, bbs.map(b => b.y2));
    const w = duo.a.width() - 40, h = duo.a.height() - 40;
    // um fluxo comprido fica legivel a partir do comeco; o resto se alcanca arrastando
    const zw = w / (x2 - x1), zh = h / (y2 - y1), all_ = Math.min(zw, zh), tb = opts().dir === 'TB';
    const z = Math.min(1.2, Math.max(all_, tb ? Math.min(zh, zw * 3) : Math.min(zw, zh * 3)));
    duo.a.viewport({zoom: z, pan: {x: 20 - x1 * z + Math.max(0, (w - (x2 - x1) * z) / 2), y: 20 - y1 * z}});
    duo.b.viewport({zoom: z, pan: duo.a.pan()});
  }

  const STN = {igual: 'igual', ip: 'so no IP', dif: 'diferente', soA: 'so em A', soB: 'so em B'};
  const stTag = st => '<span class="st ' + st + '">' + esc(STN[st]) + '</span>';
  const pair = (l, r) => '<table class="dif"><tr><td>' + (esc(l) || '-') + '</td><td>' + (esc(r) || '-') + '</td></tr></table>';
  function objDiffHtml(ob) {
    if (!CMP.details) return '<p class="meta">Linhas omitidas (--sem-config).</p>';
    return (ob.a.length + ob.b.length ? '<div class="meta">A | B</div>' + pair(ob.a.join('\n'), ob.b.join('\n')) : '') +
      (ob.ip.length ? '<details><summary class="meta">IPs (' + ob.ip.length + ')</summary>' + pair(ob.ip.map(x => x[0]).join('\n'), ob.ip.map(x => x[1]).join('\n')) + '</details>' : '');
  }

  function vsCompareHtml(id) {
    const c = CMP.vs.find(v => v.id === id), infos = ['a', 'b'].map(k => inDev(k, id) ? DEV[k].N.get(id).info : null);
    let h = '<h2>' + esc((inDev('a', id) || inDev('b', id)).name) + ' ' + stTag(c.status) + dupTag(id) + '</h2>' +
      dupOf(id).map(r => '<p>' + tag(r.level, r.level) + '<b>' + esc(r.ip) + '</b> esta nos dois F5: ' + esc(r.note) + '.<br><span class="meta">A: ' + esc(r.a.join(', ')) + '<br>B: ' + esc(r.b.join(', ')) + '</span></p>').join('') +
      '<p class="meta">Laranja: diferente. Roxo: so existe deste lado.' + (dupOf(id).length ? ' Vermelho: IP repetido.' : '') + ' IPs diferentes sao esperados e nao contam. Clique em um elemento para ver os detalhes.</p>';
    const obs = c.objects.map(k => CMP.objects[k]).filter(x => x), diff = obs.filter(x => x.status !== 'igual' && x.status !== 'ip'), order = {dif: 0, soA: 1, soB: 1};
    h += '<h3>Configuracao: ' + (diff.length ? diff.length + ' de ' + obs.length + ' objetos nao batem' : 'os ' + obs.length + ' objetos usados batem') + '</h3>';
    diff.sort((x, y) => order[x.status] - order[y.status]).forEach(x => {
      const head = stTag(x.status) + esc(x.kind) + ' <b>' + esc(x.name) + '</b>';
      h += x.status === 'soA' || x.status === 'soB' ? '<div style="margin-top:8px">' + head + '</div>'
        : '<details open><summary>' + head + '</summary>' + objDiffHtml(x) + '</details>';
    });
    const same = obs.filter(x => x.status === 'igual');
    if (same.length) h += '<details><summary>Iguais (' + same.length + ')</summary><p>' + same.map(x => esc(x.kind + ' ' + x.name)).join('<br>') + '</p></details>';
    const ips = obs.filter(x => x.status === 'ip');
    if (ips.length) h += '<details><summary class="meta">Iguais, com outro IP (' + ips.length + ')</summary>' + ips.map(x => '<p class="meta">' + esc(x.kind + ' ' + x.name) + '</p>' + (CMP.details ? pair(x.ip.map(y => y[0]).join('\n'), x.ip.map(y => y[1]).join('\n')) : '')).join('') + '</details>';
    if (!infos[0] || !infos[1]) return h;
    const L = infos.map(i => new Map(i.protection.layers.map(l => [l[0], l])));
    h += '<h3>Protecao</h3><table class="lado"><tr><td><b>Camada</b></td><td><b>A</b></td><td><b>B</b></td></tr>' + Array.from(new Set([...L[0].keys(), ...L[1].keys()])).map(k => {
      const x = L[0].get(k), y = L[1].get(k), cell = l => l ? tag(l[1], ST[l[1]]) + '<br>' + esc(l[2]) : '-';
      return '<tr' + (x && y && x[1] === y[1] && anyIp(x[2]) === anyIp(y[2]) ? '' : ' class="mud"') + '><td>' + esc(k) + '</td><td>' + cell(x) + '</td><td>' + cell(y) + '</td></tr>';
    }).join('') + '</table>';
    const lists = (title, get) => {
      const s = infos.map(i => new Map(get(i).map(g => [anyIp(g[1]), g])));
      const only = (x, y) => Array.from(x.values()).filter(g => !y.has(anyIp(g[1]))), a = only(s[0], s[1]), b = only(s[1], s[0]), li = g => '<li>' + tag(g[0], g[0]) + esc(g[1]) + '</li>';
      return '<h3>' + title + '</h3><p class="meta">' + (s[0].size - a.length) + ' em comum</p>' +
        (a.length ? '<b>So em A</b><ul class="gaps">' + a.map(li).join('') + '</ul>' : '') + (b.length ? '<b>So em B</b><ul class="gaps">' + b.map(li).join('') + '</ul>' : '');
    };
    return h + lists('Pontos desprotegidos', i => i.protection.gaps) + lists('Alertas', i => i.notices || []);
  }

  function render(starts) {
    const o = opts(), g = collect(starts, o);
    cy.elements().remove();
    cy.add(g.nodes.map(n => ({group: 'nodes', data: {id: n.id, ref: n.id, label: n.label, type: n.type, w: n.w, h: n.h}})));
    cy.add(g.edges.map(e => ({group: 'edges', data: {id: e.id, source: e.source, target: e.target, label: e.label || '', kind: e.kind || ''}})));
    $('#empty').style.display = g.nodes.length ? 'none' : 'flex';
    const layout = window.cytoscapeDagre
      ? {name: 'dagre', rankDir: o.dir, nodeSep: 22, rankSep: 70, edgeSep: 10, padding: 30}
      : {name: 'breadthfirst', directed: true, padding: 30, spacingFactor: 1.1};
    cy.layout(layout).run();
  }

  function setMode(k) {
    mode = k;
    $('#cmp').classList.toggle('on', k === 'resumo');
    $('#duo').classList.toggle('on', k === 'lado');
    $('#cy').style.display = k === 'lado' ? 'none' : '';
    $('#empty').style.display = 'none';
    document.querySelectorAll('#modes button').forEach(b => b.classList.toggle('on', b.dataset.mode === k));
    use(k === 'b' ? 'b' : 'a');
    if (k !== 'lado' && k !== 'resumo') cy.resize();
    header();
  }

  function openVs(id) {
    const sides = ['a', 'b'].filter(k => DEV[k] && inDev(k, id));
    if (mode === 'resumo') setMode('lado');
    if (mode !== 'lado' && !N.has(id)) setMode(sides[0]);
    current = id;
    if (mode === 'lado') renderDuo(id, opts()); else renderFlow(id, opts());
    renderList();
    if (mode === 'lado') { $('#det').innerHTML = vsCompareHtml(id); $('#det').scrollTop = 0; } else showDetails(id);
  }

  function showAll() {
    if (mode === 'resumo' || mode === 'lado') setMode('a');
    current = '__all__';
    render(D.nodes.filter(n => n.type === 'vs' || isUp(n.type)).map(n => n.id));
    renderList();
  }

  function ancestorsVs(id) {
    const seen = new Set([id]), out = new Set(), q = [id];
    while (q.length) {
      const cur = q.shift();
      for (const e of IN.get(cur) || []) {
        if (seen.has(e.source)) continue;
        seen.add(e.source);
        const t = N.get(e.source).type;
        if (t === 'vs') out.add(e.source);
        else if (!isUp(t)) q.push(e.source);
      }
    }
    return Array.from(out);
  }

  const ST = {ok: 'ok', parcial: 'parcial', falta: 'ausente', verificar: 'verificar', na: 'n/a'};
  const tag = (cls, txt) => '<span class="tag ' + cls + '">' + esc(txt) + '</span>';

  function rulesHtml(rules) {
    if (!rules.length) return '<p class="meta">Politica sem regras.</p>';
    const ACT = {accept: ['ok', 'libera'], 'accept-decisively': ['ok', 'libera e encerra'], drop: ['falta', 'descarta'], reject: ['falta', 'rejeita']};
    return '<table class="rules">' + rules.map((r, i) => {
      const a = ACT[r.action] || ['', r.action];
      return '<tr' + (r.off ? ' class="off"' : '') + '><td>' + (i + 1) + '. <b>' + esc(r.name) + '</b> ' + tag(a[0], a[1]) + (r.off ? ' (desabilitada)' : '') +
        '<br>' + esc(r.proto === 'any' ? 'qualquer protocolo' : r.proto) + ' \u00b7 de ' + esc(r.src || 'qualquer origem') + ' \u2192 ' + esc(r.dst || 'qualquer destino') +
        ' \u00b7 ' + (r.log ? 'com log' : 'sem log') + (r.note ? '<br><span class="meta">' + esc(r.note) + '</span>' : '') + '</td></tr>';
    }).join('') + '</table>';
  }

  function stepsHtml(steps) {
    if (!steps.length) return '';
    return '<h3>Ordem de execucao</h3><ol class="steps">' + steps.map(s => '<li><b>' + esc(s.event) + '</b> \u00b7 ' + esc(s.title) +
      (s.note ? ' <span class="meta">(' + esc(s.note) + ')</span>' : '') +
      (s.ends ? ' ' + tag('falta', s.ends === 'all' ? 'FIM para todas as requisicoes' : 'FIM em parte dos casos') : '') + '</li>').join('') + '</ol>' +
      '<p class="meta">No mesmo evento, a LTM policy roda antes das iRules. Entre iRules, roda primeiro a de menor priority (padrao 500) e, no empate, ' +
      'a que vem antes no VS. Um redirect nao impede as iRules seguintes de rodar, a menos que haja event disable. ' +
      'FIM marca o ramo que encerra a requisicao; sem event disable, as iRules seguintes ainda podem rodar. ' +
      'Se mais de uma regra escolher pool, vale a ultima.</p>';
  }

  function protectionHtml(p) {
    let h = '<h3>Pontos desprotegidos (' + p.gaps.length + ')</h3>';
    h += p.gaps.length ? '<ul class="gaps">' + p.gaps.map(g => '<li>' + tag(g[0], g[0]) + esc(g[1]) + '</li>').join('') + '</ul>'
      : '<p class="meta">Nenhum ponto encontrado nas verificacoes feitas.</p>';
    h += '<h3>Camadas de protecao</h3><table>' + p.layers.map(l => '<tr><td>' + esc(l[0]) + '</td><td>' + tag(l[1], ST[l[1]]) + esc(l[2]) + '</td></tr>').join('') + '</table>';
    p.afm.forEach(a => {
      const n = N.get(a.id);
      h += '<details open><summary>Regras do AFM: ' + esc(n.label.split('\n')[0].replace(/^AFM /, '')) + ' \u00b7 ' + esc(a.ctx) + ' \u00b7 ' + esc(a.state) + '</summary>' +
        (n.info.rules ? rulesHtml(n.info.rules) : '<p class="meta">Politica nao encontrada na configuracao lida.</p>') + '</details>';
    });
    return h + '<h3>Configuracao do VS</h3>';
  }

  function showDetails(id) {
    const n = N.get(id);
    if (!n) return;
    const info = n.info || {};
    let h = '<h2>' + esc(n.label.replace(/\n/g, ' \u00b7 ')) + '</h2><div class="meta">' + esc((TYPES[n.type] || [n.type])[0]) + '</div>';
    if (mode === 'lado') h = '<p><button data-back="1">Voltar a comparacao do VS</button> <span class="meta">detalhes do equipamento ' + (D === DATA ? 'A' : 'B') + '</span></p>' + h;
    const ob = objOf(id);
    if (ob && ob.status !== 'igual' && ob.status !== 'ip') h += '<h3>Comparacao ' + stTag(ob.status) + '</h3>' + (ob.status === 'dif' ? objDiffHtml(ob) : '');
    if (info.steps) h += stepsHtml(info.steps);
    if (info.notices && info.notices.length) h += '<h3>Alertas deste VS (' + info.notices.length + ')</h3><ul class="gaps">' +
      info.notices.map(g => '<li>' + tag(g[0], g[0]) + esc(g[1]) + '</li>').join('') + '</ul>';
    if (info.protection) h += protectionHtml(info.protection);
    if (info.fields && info.fields.length) {
      h += '<table>' + info.fields.map(f => '<tr><td>' + esc(f[0]) + '</td><td>' + esc(f[1]).replace(/\n/g, '<br>') + '</td></tr>').join('') + '</table>';
    }
    if (info.rules) h += '<h3>Regras, na ordem de avaliacao</h3>' + rulesHtml(info.rules);
    if (n.type === 'vs' && id !== current) h += '<p><button data-open="' + esc(id) + '">Abrir fluxo deste VS</button></p>';
    if (n.type !== 'vs') {
      const users = ancestorsVs(id);
      if (users.length) h += '<div class="meta">Usado pelos virtual servers:</div><ul>' + users.map(s => '<li><a href="#" data-open="' + esc(s) + '">' + esc(N.get(s).label.split('\n')[0]) + '</a></li>').join('') + '</ul>';
    }
    if (info.code) {
      const hl = new Set(info.lines || []);
      h += '<div class="meta">Codigo' + (hl.size ? ' (linhas relevantes destacadas)' : '') + '</div><pre>' +
        info.code.split('\n').map((l, i) => '<span class="L' + (hl.has(i + 1) ? ' hl' : '') + '"><span class="ln">' + (i + 1) + '</span>' + esc(l) + '</span>').join('') + '</pre>';
    }
    if (info.raw) h += '<details' + (info.code ? '' : ' open') + '><summary>Configuracao (bigip.conf)</summary><pre class="raw">' + esc(info.raw) + '</pre></details>';
    $('#det').innerHTML = h;
    $('#det').scrollTop = 0;
    const first = $('#det .hl');
    if (first) first.scrollIntoView({block: 'center'});
  }

  function renderList() {
    const f = $('#search').value.trim().toLowerCase(), want = $('#optSt').value;
    const rows = CMP ? CMP.vs.map(c => { const a = inDev('a', c.id), b = inDev('b', c.id); return {id: c.id, st: c.status, sides: [a, b].filter(x => x), a: a, b: b}; })
      : D.vsList.map(v => ({id: v.id, sides: [v], a: v}));
    const items = rows.filter(r => !f || r.sides.some(v => [v.name, v.dest, v.exposure].concat(v.fqdns, v.nat).join(' ').toLowerCase().includes(f)))
      .filter(r => !want || r.st === want || (want === 'x' && r.st !== 'igual') || (want === 'so' && r.st.indexOf('so') === 0) || (want === 'dup' && dupOf(r.id).length));
    const badges = v => v.layers.map(l => tag(l[1], (l[0].indexOf('WAF') === 0 ? 'WAF ' : 'AFM ') + ST[l[1]])).join('');
    $('#list').innerHTML = items.map(r => {
      const v = r.sides[0], w = r.sides[1], same = w && w.dest === v.dest;
      return '<div class="vs' + (r.id === current ? ' active' : '') + (r.sides.every(x => x.disabled) ? ' off' : '') + '" data-id="' + esc(r.id) + '">' +
        '<div class="n">' + esc(v.name) + '</div>' + (r.st ? stTag(r.st) + dupTag(r.id) : '') + '<div class="d">' + (w && !same ? 'A: ' + esc(v.dest) + '<br>B: ' + esc(w.dest) : esc(v.dest)) +
        (v.exposure ? ' \u00b7 ' + esc(v.exposure) : '') + (v.fqdns.length ? ' \u00b7 ' + esc(v.fqdns.join(', ')) : '') + '</div>' +
        (w && badges(v) !== badges(w) ? 'A ' + badges(v) + '<br>B ' + badges(w) : badges(v)) + '</div>';
    }).join('') || '<p class="meta" style="padding:0 12px">Nenhum VS encontrado.</p>';
  }

  $('#list').addEventListener('click', ev => { const el = ev.target.closest('.vs'); if (el) openVs(el.dataset.id); });
  $('#det').addEventListener('click', ev => { const a = ev.target.closest('[data-open]'); if (a) { ev.preventDefault(); openVs(a.dataset.open); }
    if (ev.target.closest('[data-back]')) $('#det').innerHTML = vsCompareHtml(current); });
  $('#search').addEventListener('input', renderList);
  $('#optSt').addEventListener('change', renderList);
  ['#optMembers', '#optUp', '#optDir'].forEach(s => $(s).addEventListener('change', () => {
    if (mode === 'resumo') return;
    if (current === '__all__') showAll(); else if (current) openVs(current);
  }));
  $('#btnAll').onclick = () => {
    if (D.nodes.length > 1500 && !confirm('Sao ' + D.nodes.length + ' elementos. O desenho pode ficar lento. Continuar?')) return;
    showAll();
  };
  $('#btnFit').onclick = () => mode === 'lado' ? fitDuo() : cy.fit(undefined, 30);
  const fileName = s => s.normalize('NFD').replace(/[^\w.-]+/g, '_');
  $('#btnPng').onclick = () => {
    if (mode === 'resumo') openVs(current || CMP.vs[0].id);
    const views = mode === 'lado' ? ['a', 'b'].filter(k => duo[k].elements().length).map(k => [duo[k], DEV[k].data.meta, k.toUpperCase()]) : [[cy, D.meta, '']];
    const nm = current === '__all__' ? 'todos' : (DEV.a.N.get(current) || N.get(current) || {label: 'fluxo'}).label.split('\n')[0];
    const bbs = views.map(v => v[0].elements().boundingBox()), y1 = Math.min.apply(null, bbs.map(b => b.y1));
    const scale = Math.min(2, 12000 / Math.max.apply(null, bbs.map(b => Math.max(b.w, b.h))), 16000 / bbs.reduce((s, b) => s + b.w, 0));
    Promise.all(views.map(v => new Promise(ok => { const i = new Image(); i.onload = () => ok(i); i.src = v[0].png({full: true, scale: scale, bg: '#ffffff'}); }))).then(imgs => {
      // cabecalho com a identificacao de cada equipamento acima do desenho
      const c = document.createElement('canvas'), x = c.getContext('2d'), font = i => (i ? '22px' : 'bold 28px') + ' system-ui, Segoe UI, sans-serif';
      const heads = views.map(v => [(v[2] ? v[2] + ' \u00b7 ' : '') + nm].concat(v[1].ident.map(f => f[0] + ': ' + f[1])));
      const wide = heads.map((ls, k) => Math.max(imgs[k].width, ...ls.map((l, i) => { x.font = font(i); return x.measureText(l).width + 60; })) + (k ? 40 : 0));
      const top = 40 + heads[0].length * 32;
      c.width = wide.reduce((a, b) => a + b, 0);
      c.height = top + Math.max(...imgs.map((im, k) => im.height + (bbs[k].y1 - y1) * scale));
      x.fillStyle = '#fff'; x.fillRect(0, 0, c.width, c.height);
      let left = 0;
      imgs.forEach((im, k) => {
        const l0 = left + (k ? 40 : 0);
        x.fillStyle = '#1f2328';
        heads[k].forEach((l, i) => { x.font = font(i); x.fillText(l, l0 + 30, 44 + i * 32); });
        x.drawImage(im, l0, top + (bbs[k].y1 - y1) * scale);
        if (k) { x.fillStyle = '#bbb'; x.fillRect(left + 18, 0, 3, c.height); }
        left += wide[k];
      });
      const a = document.createElement('a');
      a.href = c.toDataURL('image/png');
      a.download = fileName(views.map(v => v[1].file).concat(nm).join('_')) + '.png';
      a.click();
    });
  };

  function compareHtml(c) {
    const list = a => a.length ? esc(a.join('\n')).replace(/\n/g, '<br>') : '<span class="meta">nenhum</span>';
    const two = (l, r) => '<table class="dif"><tr><td>' + (esc(l) || '-') + '</td><td>' + (esc(r) || '-') + '</td></tr></table>';
    const item = d => c.details
      ? '<details><summary>' + esc(d.name) + ' <span class="meta">(' + (d.a.length + d.b.length ? (d.a.length + d.b.length) + ' linha(s) diferente(s)' : d.ip.length + ' linha(s)') +
        ')</span></summary>' +
        (d.a.length + d.b.length ? two(d.a.join('\n'), d.b.join('\n')) : '') +
        (d.ip.length ? '<div class="meta">IPs</div>' + two(d.ip.map(x => x[0]).join('\n'), d.ip.map(x => x[1]).join('\n')) : '') + '</details>'
      : '<div>' + esc(d.name) + '</div>';
    let h = '<h2>Comparacao entre os equipamentos</h2><table><tr><th>A</th><th>B</th></tr><tr><td>' +
      c.idents.map(i => i.map(f => esc(f[0] + ': ' + f[1])).join('<br>')).join('</td><td>') + '</td></tr></table>' +
      '<!--REL--><h3>Diferencas por tipo de objeto</h3><p class="meta">Datas de criacao e alteracao sao ignoradas. Senhas e chaves aparecem mascaradas e nao sao comparadas. Objetos que mudam so no IP contam como iguais.</p>' +
      '<table><tr><th>Objeto</th><th>So em A</th><th>So em B</th><th>Diferentes</th><th>Iguais</th></tr>' +
      c.groups.map(g => '<tr><td>' + esc(g.title) + '</td><td>' + [g.onlyA.length, g.onlyB.length, g.diff.length, g.same + g.ip.length].join('</td><td>') + '</td></tr>').join('') + '</table>';
    const R = c.relation, fine = c.repeated.filter(r => !r.level), head = '<tr><th>IP</th><th>A</th><th>B</th><th>Situacao</th></tr>';
    const rel = '<div class="box' + (R.warn ? ' bad' : '') + '"><b>Relacao entre os equipamentos: ' + (R.mode ? esc({standalone: 'standalone', cluster: 'cluster de failover'}[R.mode]) + '</b> (' + esc(R.how) + ')' : 'nao identificada</b>') +
      '<br>' + (R.mode === 'standalone' ? 'Cada F5 trabalha sozinho e precisa dos seus proprios IPs. O mesmo IP nos dois e um problema.' : R.mode === 'cluster' ? 'Os IPs de VS, SNAT e self IP flutuante sao compartilhados e acompanham o F5 ativo. Self IP fixo e IP de gerencia nao podem repetir.' : '') +
      (R.warn ? '<br><b>Atencao:</b> ' + esc(R.warn) : '<br><span class="meta">Na configuracao: ' + esc(R.why) + '.</span>') + '</div>' +
      '<h3>IPs repetidos nos dois F5 (' + DUPS.length + ')</h3>' + (DUPS.length ? '<table>' + head + DUPS.map(dupRow).join('') + '</table>' : '<p class="meta">Nenhum a corrigir.</p>') +
      (fine.length ? '<details><summary class="meta">Repetidos e esperados (' + fine.length + ')</summary><table>' + head + fine.map(r => dupRow(r).replace(tag('', ''), '')).join('') + '</table></details>' : '') +
      '<p class="meta">Conta VS, self IP, SNAT, NAT e IP de gerencia, mesmo com nomes diferentes. Membros de pool iguais sao normais. VS curinga (0.0.0.0) e VS de rede ficam de fora.</p>';
    h = h.replace('<!--REL-->', () => rel);
    const by = st => c.vs.filter(v => v.status === st).length, name = v => (inDev('a', v.id) || inDev('b', v.id)).name;
    h += '<h3>Situacao de cada VS</h3><p class="meta">Conta tambem os objetos que o VS usa: pools, monitores, iRules, policies, perfis e politicas de seguranca. Clique para ver os dois fluxos lado a lado.</p><p>' +
      ['igual', 'dif', 'soA', 'soB'].map(st => stTag(st) + by(st)).join(' &nbsp; ') + '</p>' +
      '<table><tr><th>VS</th><th>Situacao</th><th>O que nao bate</th></tr>' + c.vs.filter(v => v.status !== 'igual').map(v => '<tr><td><a href="#" data-open="' + esc(v.id) + '">' + esc(name(v)) + '</a></td><td>' + stTag(v.status) + '</td><td>' +
        (v.status.indexOf('so') === 0 ? esc(twinText(v.status === 'soA' ? 'a' : 'b', v.id) || '-') : esc(v.objects.map(k => c.objects[k]).filter(x => x && x.status !== 'igual' && x.status !== 'ip').map(x => x.kind + ' ' + x.name + (x.status === 'dif' ? '' : ' (' + STN[x.status] + ')')).join(', ') || 'camadas de protecao')) +
        '</td></tr>').join('') + '</table>';
    c.groups.forEach(g => {
      if (!(g.onlyA.length + g.onlyB.length + g.diff.length + g.ip.length)) return;
      h += '<h3>' + esc(g.title) + '</h3>';
      if (g.onlyA.length + g.onlyB.length) h += '<table><tr><th>So em A</th><th>So em B</th></tr><tr><td>' + list(g.onlyA) + '</td><td>' + list(g.onlyB) + '</td></tr></table>';
      if (g.diff.length) h += '<b>Diferentes</b>' + g.diff.map(item).join('');
      if (g.ip.length) h += '<details><summary class="meta">Iguais, com outro IP (' + g.ip.length + ')</summary>' + g.ip.map(item).join('') + '</details>';
    });
    return h;
  }
  if (CMP) {
    $('#cmp').innerHTML = compareHtml(CMP);
    $('#modes').classList.add('on');
    $('#cmpFilter').style.display = '';
    $('#modes').addEventListener('click', ev => {
      const k = ev.target.dataset.mode;
      if (!k) return;
      setMode(k);
      if (k === 'resumo') return;
      const id = current && current !== '__all__' ? current : CMP.vs[0].id;
      if (k !== 'lado' && !inDev(k, id)) openVs(DEV[k].data.vsList[0].id); else openVs(id);
    });
    $('#cmp').addEventListener('click', ev => { const a = ev.target.closest('[data-open]'); if (a) { ev.preventDefault(); openVs(a.dataset.open); } });
  }
  cy.on('tap', 'node', ev => {
    const t = ev.target;
    showDetails(t.data('ref'));
    cy.elements().removeClass('faded');
    // o que roda antes, mais os ramos do proprio elemento (sem os passos seguintes)
    let keep = t.union(t.predecessors()), next = t;
    while (next.length) { next = next.outgoers('edge[kind != "seq"]').targets().difference(keep); keep = keep.union(next); }
    keep = keep.union(keep.edgesWith(keep));
    cy.elements().not(keep).addClass('faded');
  });
  cy.on('tap', 'edge', ev => {
    const e = ev.target;
    cy.elements().removeClass('faded');
    showDetails(e.source().data('ref'));
  });
  cy.on('tap', ev => { if (ev.target === cy) cy.elements().removeClass('faded'); });
  cy.on('dbltap', 'node[type = "vs"]', ev => openVs(ev.target.data('ref')));

  $('#legend').innerHTML = Object.values(TYPES).map(v => '<span><i style="background:' + v[1] + ';border-color:' + v[2] + '"></i>' + esc(v[0]) + '</span>').join('') +
    '<span style="color:#1a73e8">&#9473;&#9654; ordem de execucao</span>';
  function header() {  // identificacao e alertas do equipamento em foco, ou dos dois na comparacao
    const both = CMP && mode !== 'a' && mode !== 'b', devs = both ? ['a', 'b'] : [D === DATA ? 'a' : 'b'];
    $('#ident').innerHTML = devs.map(k => (CMP ? '<b>' + k.toUpperCase() + '</b> ' : '') + DEV[k].data.meta.ident.map(f => esc(f[0]) + ': <b>' + esc(f[1]) + '</b>').join('<br>')).join('<div style="height:6px"></div>');
    $('#meta').innerHTML = devs.map(k => esc(DEV[k].data.meta.counts)).join('<br>') + '<br>Gerado em ' + esc(DATA.meta.generated);
    const list = a => '<ul>' + a.map(x => '<li>' + esc(x) + '</li>').join('') + '</ul>';
    if (both) {
      const A = DATA.alerts, B = DATA.other.alerts, ia = A.map(anyIp), ib = B.map(anyIp);
      const a = A.filter((x, i) => !ib.includes(ia[i])), b = B.filter((x, i) => !ia.includes(ib[i])), c = A.filter((x, i) => ib.includes(ia[i]));
      $('#alerts').innerHTML = '<h2>Alertas</h2>' + [['So em A', a], ['So em B', b], ['Nos dois', c]].map(g => '<details' + (g[0] === 'Nos dois' ? '' : ' open') + '><summary>' + g[0] + ' (' + g[1].length + ')</summary>' + list(g[1]) + '</details>').join('');
    } else {
      $('#alerts').innerHTML = D.alerts.length ? '<h2>Alertas (' + D.alerts.length + ')</h2>' + list(D.alerts) : '<h2>Alertas</h2><p class="meta">Nenhum.</p>';
    }
  }
  setMode(mode);
  renderList();
  if (!CMP && D.vsList.length) openVs(D.vsList[0].id);
})();
</script>
</body>
</html>
"""


def ident_fields(cfg):
    """Identificacao do equipamento para o topo do HTML, o PNG e a comparacao."""
    i = cfg.ident
    return [["Equipamento", i["host"] or "nao informado na configuracao lida"], ["Versao", "BIG-IP " + i["version"] if i["version"] else "nao informada"],
            ["Data do qkview", i["date"] or "nao informada (a entrada nao e um qkview)"], ["Origem", ", ".join(i["files"]) or "-"]]


def file_id(cfg):
    """hostname_AAAA-MM-DD, para o nome dos arquivos gerados."""
    day = "-".join(reversed(cfg.ident["date"][:10].split("/")))
    return re.sub(r"[^\w.-]+", "_", "_".join(x for x in (cfg.ident["host"], day) if x))


def page_data(builder):
    """Tudo o que a pagina mostra de um equipamento."""
    g, cfg = builder.g, builder.cfg
    vs_list = []
    for vname, v in sorted(cfg.virtuals.items()):
        up = builder.vs_up.get(vname, {"nat": [], "fqdn": [], "exposure": ""})
        vs_list.append({"id": "vs:" + vname, "name": short(vname), "dest": "%s:%s" % (v["ip"], v["port"] or "*"),
                        "disabled": v["disabled"], "fqdns": sorted(set(up["fqdn"])), "nat": sorted(set(up["nat"])),
                        "exposure": up["exposure"],
                        "layers": g.nodes["vs:" + vname]["info"]["protection"]["layers"][:2]})
    counts = "%d VS \u00b7 %d pools \u00b7 %d iRules \u00b7 %d policies" % (
        len(cfg.virtuals), len(cfg.pools), len(cfg.irules), len(cfg.policies))
    if builder.nats:
        counts += " \u00b7 %d regras NAT" % len(builder.nats)
    if builder.fqdns:
        counts += " \u00b7 %d FQDNs" % len(builder.fqdns)
    return {
        "nodes": list(g.nodes.values()), "edges": g.edges, "vsList": vs_list,
        "alerts": sorted(set(builder.alerts)),
        "meta": {"counts": counts, "generated": _dt.datetime.now().strftime("%d/%m/%Y %H:%M"),
                 "sources": cfg.sources, "ident": ident_fields(cfg), "file": file_id(cfg) or "f5"},
    }


def write_html(builder, path, title, libs_dir=None, other=None, no_config=False, mode=None):
    """other: Builder do segundo equipamento, para a comparacao; mode: standalone, cluster ou None (deduz)."""
    data = page_data(builder)
    if other:
        data["other"] = page_data(other)
        cmp_ = data["compare"] = dict(compare_vs(builder, other, mode), idents=[ident_fields(builder.cfg), ident_fields(other.cfg)],
                                      groups=compare(builder.cfg, other.cfg), details=not no_config)
        if no_config:
            for d in [d for grp in cmp_["groups"] for d in grp["diff"] + grp["ip"]] + list(cmp_["objects"].values()):
                d.update(a=[], b=[], ip=[])
    blob = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    html = (HTML_TEMPLATE.replace("__LIBS__", libs_html(libs_dir))
            .replace("__TITLE__", title.replace("<", "&lt;")).replace("__DATA__", blob))
    Path(path).write_text(html, encoding="utf-8")


CSV_COLS = ["fqdns", "nat_entrada", "exposicao", "virtual_server", "destino_vs", "estado", "mecanismo", "objeto",
            "evento", "condicao", "acao", "destino", "membros", "linha"]


def write_csv(builder, path):
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_COLS, delimiter=";", extrasaction="ignore")
        w.writeheader()
        for row in builder.flows:
            w.writerow({k: row.get(k, "") for k in CSV_COLS})


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def asm_table(fh):
    """Recorta PL_POLICIES do asm_module.xml em blocos, sem carregar o arquivo inteiro na memoria."""
    start, end, buf, inside = b"<PL_POLICIES>", b"</PL_POLICIES>", b"", False
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        buf += chunk
        if not inside:
            i = buf.find(start)
            if i < 0:
                buf = buf[-len(start):]
                continue
            buf, inside = buf[i:], True
        k = buf.find(end)
        if k >= 0:
            return buf[:k].decode("utf-8", "replace")
    return buf.decode("utf-8", "replace") if inside else ""


def load_inputs(paths, ident=None):
    """[(rotulo, texto)]; ident recebe os arquivos de origem e a data do qkview."""
    texts, newest = [], 0
    ident = {} if ident is None else ident
    for p in paths:
        P = Path(p)
        if not P.exists():
            sys.exit("arquivo nao encontrado: %s" % p)
        ident.setdefault("files", []).append(P.name or str(P))
        if P.is_dir():
            for f in sorted(list(P.rglob("bigip.conf")) + list(P.rglob("bigip_base.conf"))):
                texts.append((str(f), f.read_text(encoding="utf-8", errors="replace")))
        elif tarfile.is_tarfile(str(P)):
            with tarfile.open(str(P)) as tf:
                for m in tf:  # em sequencia: voltar atras no .gz obrigaria a descompactar de novo
                    newest = max(newest, m.mtime)
                    if m.isfile() and CONF_RE.search(m.name):
                        texts.append(("%s:%s" % (P.name, m.name), tf.extractfile(m).read().decode("utf-8", "replace")))
                    elif m.isfile() and m.name.lstrip("./") == "asm_module.xml":
                        table = asm_table(tf.extractfile(m))
                        if table:
                            texts.append(("%s:%s" % (P.name, m.name), table))
        else:
            texts.append((str(P), P.read_text(encoding="utf-8", errors="replace")))
            if "status.availability-state" in texts[-1][1]:
                ident["status_date"] = _dt.datetime.fromtimestamp(P.stat().st_mtime).strftime("%d/%m/%Y %H:%M") + " (data do arquivo)"
    if newest:  # o arquivo mais novo do pacote e gravado durante a coleta
        ident["date"] = _dt.datetime.fromtimestamp(newest).strftime("%d/%m/%Y %H:%M")
    if not texts:
        sys.exit("nenhum bigip.conf encontrado nas entradas informadas")
    return texts


def load_device(paths, anon=None):
    cfg = F5Config(anon)
    for label, text in load_inputs(paths, cfg.ident):
        cfg.load(label, text)
    if anon:
        cfg.ident["files"] = [anon.text(f) for f in cfg.ident["files"]]
    return cfg


def main(argv=None):
    ap = argparse.ArgumentParser(description="Gera fluxograma interativo das aplicacoes F5 BIG-IP.")
    ap.add_argument("inputs", nargs="+", help="qkview, bigip.conf ou diretorio")
    ap.add_argument("-o", "--output", help="arquivo HTML de saida (padrao: f5_fluxo_<hostname>_<data>.html)")
    ap.add_argument("--comparar", metavar="ARQ", help="segundo equipamento, para comparar com a entrada (qkview, bigip.conf ou diretorio)")
    ap.add_argument("--modo", choices=("standalone", "cluster"), help="relacao entre os dois F5 comparados (padrao: deduz dos device groups). "
                    "Em standalone, IP igual nos dois e apontado como problema")
    ap.add_argument("--anonimizar", action="store_true", help="troca nomes, IPs, hosts e certificados por valores ficticios")
    ap.add_argument("--sem-config", action="store_true", help="omite a configuracao bruta e o codigo das iRules")
    ap.add_argument("--title", default="Fluxo das aplicacoes F5")
    ap.add_argument("--nat", "--firewall", "--fortigate", dest="nat", action="append", default=[],
                    help="config do firewall/NAT de entrada: 'arquivo' (tipo detectado) ou 'tipo:arquivo'. "
                         "Tipos: %s. Pode repetir para varios equipamentos." % ", ".join(NAT_PARSERS))
    ap.add_argument("--nat-csv", "--fw-csv", dest="nat_csv", action="append", default=[],
                    help="CSV generico de NAT: nome,ip_publico,porta_publica,ip_interno,porta_interna[,dispositivo]")
    ap.add_argument("--fqdns", action="append", default=[], help="CSV fqdn,ip")
    ap.add_argument("--zone", action="append", default=[], help="arquivo de zona BIND")
    ap.add_argument("--origin", default=None, help="origem da zona, se o arquivo nao tiver $ORIGIN")
    ap.add_argument("--csv", help="exporta os caminhos em CSV (separador ;)")
    ap.add_argument("--json", help="exporta o grafo em JSON")
    ap.add_argument("--libs", help="outra pasta com cytoscape.min.js, dagre.min.js e cytoscape-dagre.js (padrao: libs/, ao lado do script)")
    a = ap.parse_args(argv)

    packs = [p for p in a.inputs if Path(p).is_file() and tarfile.is_tarfile(p)]
    if len(packs) == 2 and not a.comparar:  # dois qkviews: compara em vez de misturar os objetos
        a.comparar = packs[1]
        a.inputs = [p for p in a.inputs if p != packs[1]]
    elif len(packs) > 1:
        print("aviso: %d qkviews na mesma entrada; objetos de mesmo nome sao sobrescritos. Para comparar, informe dois." % len(packs), file=sys.stderr)
    anon = Anonymizer() if a.anonimizar else None
    cfg = load_device(a.inputs, anon)
    other = load_device([a.comparar], anon) if a.comparar else None

    vips = []
    for f in a.nat:
        vips += load_nat(f)
    for f in a.nat_csv:
        vips += load_nat("csv:" + f)

    recs = []
    for f in a.fqdns:
        recs += load_fqdn_csv(f)
    for f in a.zone:
        recs += parse_zone(Path(f).read_text(encoding="utf-8", errors="replace"), a.origin)
    vips = [{k: mask_secrets(x) if isinstance(x, str) else x for k, x in r.items()} for r in vips]
    if anon:
        vips, recs = anon.deep(vips), [(anon.text(n), t, anon.text(val)) for n, t, val in recs]
    fqdns = resolve_fqdns(recs) if recs else {}

    b = Builder(cfg, vips, fqdns).build()
    b2 = Builder(other, vips, fqdns).build() if other else None
    if a.sem_config:
        for n in [n for x in (b, b2) if x for n in x.g.nodes.values()]:
            for k in ("raw", "code", "lines"):
                n["info"].pop(k, None)
    name = file_id(cfg)
    a.output = a.output or "f5_fluxo%s.html" % ("_" + name if name else "")
    write_html(b, a.output, a.title, a.libs, b2, a.sem_config, a.modo)
    if a.csv:
        write_csv(b, a.csv)
    if a.json:
        Path(a.json).write_text(json.dumps({"nodes": list(b.g.nodes.values()), "edges": b.g.edges},
                                           ensure_ascii=False, indent=1), encoding="utf-8")

    print("Fontes: %s" % ", ".join(cfg.sources))
    print("%d virtual servers, %d pools, %d iRules, %d LTM policies, %d data-groups"
          % (len(cfg.virtuals), len(cfg.pools), len(cfg.irules), len(cfg.policies), len(cfg.datagroups)))
    if vips:
        print("%d regras de NAT de entrada no total" % len(vips))
    if fqdns:
        print("%d FQDNs lidos" % len(fqdns))
    if a.modo and not other:
        print("aviso: --modo so vale para a comparacao de dois equipamentos", file=sys.stderr)
    if other:
        rel = relation(cfg, other, a.modo)
        rows = repeated_ips(cfg, other, rel["mode"])
        print("modo: %s (%s)" % (rel["mode"] or "nao identificado", rel["how"] + ": " + rel["why"] if rel["how"] == "detectado" else rel["how"] or rel["why"]))
        if rel["warn"]:
            print("aviso: " + rel["warn"], file=sys.stderr)
        print("IPs do proprio F5 repetidos nos dois: %d, sendo %d a corrigir ou conferir" % (len(rows), len([r for r in rows if r["level"]])))
        for grp in compare(cfg, other):
            print("comparacao, %s: %d so em A, %d so em B, %d diferentes, %d iguais"
                  % (grp["title"], len(grp["onlyA"]), len(grp["onlyB"]), len(grp["diff"]), grp["same"] + len(grp["ip"])))
    print("%d alertas" % len(set(b.alerts)))
    print("HTML: %s" % a.output)
    if a.csv:
        print("CSV:  %s" % a.csv)


if __name__ == "__main__":
    main()
