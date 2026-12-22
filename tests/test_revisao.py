"""Monitores, iRules, passos do fluxo, alertas, comparacao, anonimizacao e segredos.

Toda configuracao daqui e ficticia. Uso: python -m unittest discover tests
"""
import io
import json
import re
import sys
import tarfile
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import f5flow  # noqa: E402

LOJA = """#TMSH-VERSION: 17.1.0

ltm node /Common/loja01 {
    address 10.20.0.11
}
ltm pool /Common/pool_loja {
    load-balancing-mode least-connections-member
    members {
        /Common/loja01:8080 {
            address 10.20.0.11
        }
    }
    monitor min 1 of { /Common/mon_a /Common/mon_b }
}
ltm pool /Common/pool_estoque {
    members {
        /Common/loja01:9090 {
            address 10.20.0.11
            session user-disabled
        }
    }
    monitor /Common/mon_a and /Common/mon_b
}
ltm pool /Common/pool_solto {
    members {
        /Common/loja01:7070 {
            address 10.20.0.11
        }
    }
}
ltm monitor http /Common/mon_a {
    recv OK
    send "GET /saude HTTP/1.1\\r\\nHost: loja.exemplo.com.br\\r\\nAuthorization: Basic c2VuaGE6MTIzNA==\\r\\n"
}
ltm persistence cookie /Common/pers_loja {
    method insert
}
ltm profile client-ssl /Common/cssl_loja {
    cert-key-chain {
        loja {
            cert /Common/loja_2025.crt
            key /Common/loja_2025.key
            passphrase $M$xy$abcdefgh==
        }
    }
}
security ip-intelligence policy /Common/ipi_borda {
    default-action drop
}
ltm policy /Common/pol_waf {
    requires { http }
    rules {
        checkout {
            actions {
                0 {
                    asm
                    enable
                    policy /Common/waf_checkout
                }
            }
            conditions {
                0 {
                    http-uri
                    path
                    starts-with
                    values { /checkout }
                }
            }
            ordinal 1
        }
        resto {
            actions {
                0 {
                    asm
                    enable
                    policy /Common/waf_padrao
                }
            }
            ordinal 2
        }
    }
    strategy /Common/first-match
}
ltm rule /Common/ir_loja {
# comentario do time loja-alfa
priority 200
when HTTP_REQUEST {
    set api_token "abc123segredo"
    if { [HTTP::path] eq "/" } {
        HTTP::path "/app"
    } elseif { [HTTP::path] starts_with "/adm" } {
        if { [IP::client_addr] eq "10.9.9.9" } {
            pool pool_estoque
        } else {
            reject
        }
    } else {
        switch -glob -- [string tolower [HTTP::host]] {
            "a.exemplo.com.br" -
            "b.exemplo.com.br" { pool pool_loja }
            default { HTTP::redirect "http://loja.exemplo.com.br/" ; event disable all }
        }
    }
}
when HTTP_RESPONSE {
    STREAM::disable
    if { [HTTP::header Content-Type] contains "text" } {
        STREAM::expression {@http://velho.exemplo.com.br:80@https://loja.exemplo.com.br@}
        STREAM::enable
    }
    if { [HTTP::status] == 404 } {
        HTTP::redirect "https://loja.exemplo.com.br/erro"
    }
}
}
ltm rule /Common/ir_log {
when HTTP_REQUEST priority 100 {
    set host [HTTP::host]
    log local0. "pedido"
}
}
ltm virtual /Common/vs_loja {
    destination /Common/200.100.50.10:443
    fallback-persistence /Common/source_addr
    ip-intelligence-policy /Common/ipi_borda
    persist {
        /Common/pers_loja {
            default yes
        }
    }
    policies {
        /Common/pol_waf { }
    }
    pool /Common/pool_loja
    profiles {
        /Common/http { }
        /Common/cssl_loja {
            context clientside
        }
        /Common/serverssl {
            context serverside
        }
        /Common/stream { }
        /Common/websecurity { }
    }
    rules {
        /Common/ir_loja
        /Common/ir_log
    }
}
ltm virtual /Common/vs_dns {
    destination /Common/10.30.0.53:53
    ip-protocol udp
    pool /Common/pool_solto
    profiles {
        /Common/udp { }
    }
}
"""
BASE = """sys global-settings {
    hostname bigip-a.exemplo.com.br
}
net route-domain /Common/0 {
    id 0
}
"""


def build(*confs, **kw):
    cfg = f5flow.F5Config(kw.get("anon"))
    for i, c in enumerate(confs):
        cfg.load("conf%d" % i, c)
    return f5flow.Builder(cfg).build()


def info(b, vs="/Common/vs_loja"):
    return b.g.nodes["vs:" + vs]["info"]


def steps(b, vs="/Common/vs_loja"):
    return info(b, vs)["steps"]


def step(b, event, title="", vs="/Common/vs_loja"):
    return next(s for s in steps(b, vs) if s["event"].startswith(event) and title in s["title"])


def vs(rules="", profiles="/Common/http { }\n/Common/clientssl { }", extra=""):
    names = "\n".join("/Common/" + r for r in rules.split())
    return ("ltm pool /Common/p {\n members {\n /Common/a:80 {\n address 10.1.0.1\n }\n }\n monitor /Common/http\n}\n"
            "ltm virtual /Common/vs_loja {\n destination /Common/10.0.0.1:443\n pool /Common/p\n profiles {\n%s\n }\n"
            " rules {\n%s\n }\n%s\n}\n" % (profiles, names, extra))


def rule(name, code):
    return "ltm rule /Common/%s {\n%s\n}\n" % (name, code)


def acts(code):
    return [(a["kind"], a["target"], a["say"]) for a in f5flow.analyze_irule(code)]


def notices(b, name="/Common/vs_loja"):
    return " | ".join(n[1] for n in info(b, name).get("notices", []))


class Monitores(unittest.TestCase):
    def spec(self, line):
        return f5flow.monitor_spec(f5flow.parse_body(line + "\n"))

    def test_formatos(self):
        s = self.spec("monitor min 2 of { /Common/a /Common/b /Common/c }")
        self.assertEqual((s["names"], s["min"]), (["/Common/a", "/Common/b", "/Common/c"], "2"))
        self.assertEqual(s["text"], "minimo de 2 de 3: a, b, c")
        self.assertEqual(self.spec("monitor /Common/a and b")["names"], ["/Common/a", "/Common/b"])
        self.assertEqual(self.spec("monitor /Common/a")["text"], "a")
        self.assertEqual(self.spec("monitor none")["text"], "nenhum")
        self.assertEqual(self.spec("lb x")["names"], [])

    def test_no_mapa_e_alerta_de_pool_sem_monitor(self):
        b = build(LOJA)
        f = b.g.nodes["pool:/Common/pool_loja"]["info"]["fields"]
        self.assertIn(["Monitor", "minimo de 1 de 2: mon_a, mon_b"], f)
        self.assertTrue([x for x in f if x[0] == "Monitor mon_b"])
        sem = [a for a in b.alerts if a.startswith("Pool sem monitor")]
        self.assertEqual(len(sem), 1)
        self.assertIn("pool_solto", sem[0])

    def test_estado_e_configuracao(self):
        b = build(LOJA)
        f = dict(b.g.nodes["mem:10.20.0.11:8080"]["info"]["fields"])
        self.assertEqual(f["Configuracao"], "habilitado")
        self.assertIn("so a configuracao", f["Estado real (saude)"])

    def test_estado_real_da_saida_do_tmsh(self):
        st = ("ltm pool /Common/pool_loja {\n members {\n /Common/loja01:8080 {\n addr 10.20.0.11\n"
              " status.availability-state offline\n status.enabled-state enabled\n status.status-reason \"sem resposta\"\n }\n }\n}\n")
        cfg = f5flow.F5Config()
        for t in (LOJA, st):
            cfg.load("x", t)
        cfg.ident["status_date"] = "01/02/2030 10:00"
        n = f5flow.Builder(cfg).build().g.nodes["mem:10.20.0.11:8080"]
        self.assertIn("down em 01/02/2030 10:00", n["label"])
        self.assertIn("sem resposta", dict(n["info"]["fields"])["Estado real (saude)"])
        self.assertEqual(cfg.pools["/Common/pool_loja"]["monitor"]["min"], "1")  # o estado nao substitui a configuracao


class LeituraDeIrules(unittest.TestCase):
    def test_if_elseif_else_aninhado(self):
        code = ('when HTTP_REQUEST {\n if { [HTTP::path] eq "/a" } {\n  if { [HTTP::method] eq "POST" } {\n   pool p1\n  } else {\n   pool p2\n  }\n'
                ' } elseif { [HTTP::path] eq "/b" } { pool p3 } else { reject }\n}')
        self.assertEqual(acts(code), [
            ("pool", "p1", "path = /a E method = POST"), ("pool", "p2", "path = /a E senao (nao casou: method = POST)"),
            ("pool", "p3", "senao, se path = /b"), ("reject", "reject", "senao (nao casou: path = /a; path = /b)")])

    def test_switch(self):
        code = 'when HTTP_REQUEST {\n switch -glob [HTTP::path] {\n  "/a*" -\n  "/b*" { pool p1 }\n  default {\n   pool p2\n  }\n }\n}'
        self.assertEqual(acts(code), [("pool", "p1", "path casa com /a* ou /b*"), ("pool", "p2", "path = nenhum dos outros casos")])

    def test_condicao_em_varias_linhas_e_comentario(self):
        code = ('when HTTP_REQUEST {\n # pool antigo\n if { ([HTTP::host] eq "x.exemplo.com") &&\n   !([HTTP::uri] contains "/y") } {\n  pool p1 ; # fim\n }\n'
                ' log local0. "pool falso"\n set x "pool z"\n}')
        self.assertEqual(acts(code), [("pool", "p1", "(host = x.exemplo.com) E NAO (uri contem /y)")])
        self.assertEqual(f5flow.analyze_irule(code)[0]["line"], 5)

    def test_reescritas(self):
        code = ('when HTTP_REQUEST {\n if { [HTTP::path] eq "/" } { HTTP::path "/app" }\n HTTP::header replace X-Origem "loja"\n HTTP::uri\n}\n'
                'when HTTP_RESPONSE {\n if { [HTTP::header Content-Type] contains "text" } {\n  STREAM::expression {@http:@https:@ #a#b#}\n  STREAM::enable\n }\n}')
        self.assertEqual(acts(code), [
            ("rewrite", "path -> /app", "path = /"), ("rewrite", "cabecalho X-Origem -> loja", ""),
            ("rewrite", "troca no conteudo:\nhttp: -> https:\na -> b\n(stream ligado aqui)", "cabecalho Content-Type contem text")])

    def test_descricao_sem_destino(self):
        d = lambda body: f5flow.describe(f5flow.irule_blocks("when HTTP_REQUEST {\n%s\n}" % body)[0])
        self.assertEqual(d("set a 1\nset b 2"), "so grava variaveis: a, b")
        self.assertEqual(d("STREAM::disable"), "desliga o stream")
        self.assertEqual(d('if { 1 } { log local0. "x" }'), "registra log")
        self.assertEqual(d(""), "nao executa nada")
        self.assertNotIn("sem destino detectado", json.dumps(steps(build(LOJA))))

    def test_priority(self):
        corpo = "when HTTP_REQUEST%s {\n log local0. x\n}"
        b = build(vs("a b c d"), rule("a", "priority 900\n" + corpo % ""), rule("b", corpo % ""),
                  rule("c", corpo % " priority 100"), rule("d", corpo % ""))
        self.assertEqual([s["title"] for s in steps(b) if s["event"] == "HTTP_REQUEST"], ["iRule c", "iRule b", "iRule d", "iRule a"])

    def test_todos_os_caminhos(self):
        def c(body):
            return f5flow.covers(f5flow.irule_blocks("when HTTP_REQUEST {\n%s\n}" % body)[0]["tree"], f5flow.ENDS + f5flow.CHOOSES)[0]
        self.assertTrue(c("if { 1 } { pool a } else { reject }"))
        self.assertFalse(c("if { 1 } { pool a } elseif { 2 } { reject }"))
        self.assertFalse(c("if { 1 } { return }\npool a"))
        self.assertTrue(c("if { 1 } { pool a ; return }\npool b"))
        self.assertTrue(c("switch $x { a { pool a } default { pool b } }"))
        self.assertFalse(c("switch $x { a { pool a } b { pool b } }"))
        self.assertFalse(c("foreach i $l { pool a }"))


class Passos(unittest.TestCase):
    def test_ordem_completa(self):
        self.assertEqual([s["event"] for s in steps(build(LOJA, BASE))], [
            "IP Intelligence virtual server", "TLS com o cliente", "HTTP_REQUEST", "HTTP_REQUEST", "HTTP_REQUEST", "WAF inspeciona",
            "Balanceamento", "TLS com o servidor", "HTTP_RESPONSE"])

    def test_varias_politicas_de_waf_em_um_passo(self):
        b = build(LOJA)
        waf = [s for s in steps(b) if s["event"] == "WAF inspeciona"]
        self.assertEqual(len(waf), 1)
        alt = [(b.g.nodes[x["cond"]]["label"], x["targets"][0][0]) for x in waf[0]["branches"]]
        self.assertEqual([t for _c, t in alt], ["waf:/Common/waf_checkout", "waf:/Common/waf_padrao"])
        self.assertIn("/checkout", alt[0][0])
        self.assertIn("sempre", alt[1][0])
        t = step(b, "HTTP_REQUEST", "LTM policy")["branches"][0]["targets"][0]
        self.assertEqual(t[2]["type"], "wafon")
        self.assertIn("(inspecao no passo %d)" % waf[0]["n"], t[2]["label"])

    def test_uma_politica_de_waf(self):
        b = build(vs("r", extra=""), rule("r", "when HTTP_REQUEST {\n if { [HTTP::path] eq \"/x\" } { ASM::enable /Common/w }\n}"))
        s = step(b, "WAF")
        self.assertEqual((s["title"], s["branches"]), ("w", []))
        self.assertIn("so se foi habilitado antes", s["note"])

    def test_fim(self):
        b = build(LOJA)
        self.assertEqual([s["ends"] for s in steps(b) if s["title"].startswith("iRule")], ["", "some", "some"])
        self.assertTrue(any(n["label"].startswith("FIM: redirect") for n in b.g.nodes.values()))
        b = build(vs("r"), rule("r", 'when HTTP_REQUEST {\n HTTP::respond 503 content "x"\n}'))
        self.assertEqual(step(b, "HTTP_REQUEST")["ends"], "all")

    def test_balanceamento(self):
        b = build(LOJA)
        s = step(b, "Balanceamento")
        for t in ("persistencia: pers_loja (cookie)", "fallback: source_addr", "metodo: varia por pool", "so se nada acima"):
            self.assertIn(t, s["note"])
        self.assertEqual(s["branches"][0]["targets"][0][0], "pool:/Common/pool_loja")

    def test_default_pool_nao_usado(self):
        tudo = 'when HTTP_REQUEST {\n if { [HTTP::path] eq "/" } { pool p } else { reject }\n}'
        self.assertIn("default pool nao e usado", step(build(vs("r"), rule("r", tudo)), "Balanceamento")["note"])
        antes = 'when HTTP_REQUEST priority 1 {\n if { [HTTP::path] eq "/z" } { event disable all }\n}'
        self.assertNotIn("nao e usado", step(build(vs("r s"), rule("r", tudo), rule("s", antes)), "Balanceamento")["note"])
        self.assertNotIn("nao e usado", step(build(vs("r", "/Common/tcp { }"), rule("r", tudo)), "Balanceamento")["note"])

    def test_vs_sem_http(self):
        b = build(LOJA)
        self.assertEqual([s["event"] for s in steps(b, "/Common/vs_dns")], ["Balanceamento"])
        self.assertEqual(notices(b, "/Common/vs_dns"), "")

    def test_event_disable(self):
        b = build(vs("a b c"), rule("a", "when HTTP_REQUEST {\n event disable\n}"),
                  rule("b", "when HTTP_REQUEST {\n HTTP::redirect \"https://x.exemplo.com/\"\n event disable all\n}"),
                  rule("c", "when HTTP_REQUEST {\n if { 1 } {\n  event disable all\n  HTTP::respond 403 content x Connection close\n }\n}"))
        self.assertIn("este evento nao roda mais", step(b, "HTTP_REQUEST", "iRule a")["note"])
        self.assertIn("nenhum evento roda mais", step(b, "HTTP_REQUEST", "iRule b")["note"])
        self.assertIn("A iRule a (linha 2)", notices(b))
        self.assertIn("A iRule b (linha 3)", notices(b))
        self.assertNotIn("A iRule c", notices(b))


class Alertas(unittest.TestCase):
    def test_redirect_stream_e_erro(self):
        n = notices(build(LOJA))
        self.assertIn("redireciona para http:// em um VS HTTPS", n)
        self.assertIn("so troca URLs com ':80'", n)
        self.assertIn("transforma erro 403/404 em redirect", n)
        self.assertIn("nenhum e host deste VS", n)

    def test_stream_certo_nao_alerta(self):
        code = ('when HTTP_REQUEST {\n if { [HTTP::host] eq "loja.exemplo.com.br" } { set x 1 }\n}\n'
                'when HTTP_RESPONSE {\n STREAM::expression {@http://loja.exemplo.com.br@https://loja.exemplo.com.br@}\n STREAM::enable\n}')
        self.assertEqual(notices(build(vs("r"), rule("r", code))), "")

    def test_afm_nao_verificado(self):
        gaps = lambda b: " ".join(g[1] for g in info(b)["protection"]["gaps"])
        self.assertIn("nao foi possivel verificar o contexto global nem o route domain 0", gaps(build(LOJA)))
        self.assertIn("verificados os contextos global, route domain 0 e VS", gaps(build(LOJA, BASE)))
        self.assertIn("nao foi possivel verificar o contexto route domain 7",
                      gaps(build(LOJA.replace("200.100.50.10:443", "200.100.50.10%7:443"), BASE)))


class Comparacao(unittest.TestCase):
    def test_diferencas(self):
        a, b = f5flow.F5Config(), f5flow.F5Config()
        a.load("a", LOJA)
        b.load("b", LOJA.replace("200.100.50.10:443", "200.100.50.20:443").replace("least-connections-member", "round-robin")
               .replace("ltm pool /Common/pool_solto {", "ltm pool /Common/pool_novo {\n    creation-time 2030-01-01:00:00:00")
               .replace("$M$xy$abcdefgh==", "$M$zz$outrovalor=="))
        g = {x["title"]: x for x in f5flow.compare(a, b)}
        self.assertEqual((g["Pools"]["onlyA"], g["Pools"]["onlyB"]), (["pool_solto"], ["pool_novo"]))
        self.assertEqual([(d["name"], d["a"], d["b"]) for d in g["Pools"]["diff"]],
                         [("pool_loja", ["load-balancing-mode least-connections-member"], ["load-balancing-mode round-robin"])])
        self.assertEqual([d["name"] for d in g["Virtual servers"]["ip"]], ["vs_loja"])
        self.assertFalse(g["Virtual servers"]["diff"] or g["Perfis"]["diff"] or g["iRules"]["diff"])

    def test_datas_e_ordem(self):
        a, b = f5flow.F5Config(), f5flow.F5Config()
        a.load("a", "ltm pool /Common/x {\n creation-time 2030-01-01:00:00:00\n monitor /Common/m\n min-active-members 1\n}\n" + vs("r s"))
        b.load("b", "ltm pool /Common/x {\n min-active-members 1\n monitor /Common/m\n last-modified-time 2031-01-01:00:00:00\n}\n" + vs("s r"))
        g = {x["title"]: x for x in f5flow.compare(a, b)}
        self.assertEqual(g["Pools"]["same"], 2)
        self.assertEqual(g["Virtual servers"]["diff"][0]["a"], ["rules, na ordem: /Common/r, /Common/s"])


    def test_situacao_do_vs_conta_o_que_ele_usa(self):
        so = "ltm virtual /Common/vs_%s {\n destination /Common/10.30.0.60:80\n}\n"
        a = build(LOJA + so % "a", BASE)
        c = lambda conf: {v["id"][11:]: v["status"] for v in f5flow.compare_vs(a, build(conf, BASE))["vs"]}
        self.assertEqual(c(LOJA + so % "a"), {"vs_loja": "igual", "vs_dns": "igual", "vs_a": "igual"})
        self.assertEqual(c(LOJA + so % "b"), {"vs_loja": "igual", "vs_dns": "igual", "vs_a": "soA", "vs_b": "soB"})
        ip = c(LOJA.replace("10.30.0.53", "10.31.0.53") + so % "a")
        self.assertEqual((ip["vs_dns"], ip["vs_loja"]), ("igual", "igual"))  # IP diferente e esperado
        # iRule, monitor do pool escolhido pela iRule e modo do WAF mudam o VS que os usa, e so ele
        for de, para in (('"/app"', '"/novo"'), ("recv OK", "recv PRONTO"), ("monitor /Common/mon_a and /Common/mon_b", "monitor /Common/mon_b")):
            r = c(LOJA.replace(de, para) + so % "a")
            self.assertEqual((r["vs_loja"], r["vs_dns"]), ("dif", "igual"), de)
        waf = "asm policy /Common/waf_padrao {\n active\n%s}\n"
        x, y = build(LOJA, BASE, waf % ""), build(LOJA, BASE, waf % "")
        x.cfg.asm_policies["/Common/waf_padrao"]["mode"], y.cfg.asm_policies["/Common/waf_padrao"]["mode"] = "enabled", "disabled"
        r = f5flow.compare_vs(x, y)
        self.assertEqual({v["id"]: v["status"] for v in r["vs"]}, {"vs:/Common/vs_loja": "dif", "vs:/Common/vs_dns": "igual"})
        self.assertIn("modo do WAF: bloqueio", r["objects"]["asm policy|/Common/waf_padrao"]["a"])


def grupo(nome, tipo, *hosts, asm="disabled"):
    return "cm device-group /Common/%s {\n asm-sync %s\n devices {\n%s\n }\n type %s\n}\n" % (
        nome, asm, "\n".join("/Common/%s.exemplo.com.br { }" % h for h in hosts), tipo)


def f5(host, *extra):
    cfg = f5flow.F5Config()
    cfg.load("x", "sys global-settings {\n hostname %s.exemplo.com.br\n}\ncm device /Common/%s.exemplo.com.br {\n hostname %s.exemplo.com.br\n self-device true\n}\n"
             % (host, host, host) + grupo("device_trust_group", "sync-only", "f5a", "f5b") + "".join(extra))
    return cfg


class StandaloneOuCluster(unittest.TestCase):
    def test_modo_detectado(self):
        r = lambda ga, gb, m=None: f5flow.relation(f5("f5a", ga), f5("f5b", gb), m)
        waf, fo = grupo("sync_waf", "sync-only", "f5a", "f5b", asm="enabled"), grupo("par", "sync-failover", "f5a", "f5b")
        self.assertEqual((r(waf, waf)["mode"], r(waf, waf)["warn"]), ("standalone", ""))
        self.assertIn("so o WAF e sincronizado, pelo grupo sync_waf", r(waf, waf)["why"])
        self.assertEqual(r(waf + fo, waf + fo)["mode"], "cluster")
        self.assertEqual(r("", "")["mode"], "standalone")
        # cada um em um cluster com outro par: entre os dois, standalone
        self.assertEqual(r(grupo("par", "sync-failover", "f5a", "f5c"), grupo("par", "sync-failover", "f5b", "f5d"))["mode"], "standalone")
        self.assertIn("nao combina", r(fo, fo, "standalone")["warn"])
        self.assertEqual(r(fo, fo, "standalone")["mode"], "standalone")
        vazio = f5flow.relation(f5flow.F5Config(), f5flow.F5Config())
        self.assertEqual(vazio["mode"], "")
        self.assertIn("--modo", vazio["warn"])

    A = ("ltm virtual /Common/v1 {\n destination /Common/10.0.0.1:443\n mask 255.255.255.255\n}\nltm virtual /Common/tudo {\n destination /Common/0.0.0.0:0\n mask any\n}\n"
         "ltm virtual /Common/rede {\n destination /Common/10.8.0.0:0\n mask 255.255.0.0\n}\nnet self /Common/s1 {\n address 10.0.0.5/24\n traffic-group /Common/traffic-group-local-only\n}\n"
         "net self /Common/flut {\n address 10.0.0.6/24\n traffic-group /Common/traffic-group-1\n}\nltm snat-translation /Common/10.0.0.7 {\n address 10.0.0.7\n}\n"
         "sys management-ip 192.168.1.10/24 { }\nltm pool /Common/p {\n members {\n /Common/n:80 {\n address 10.0.0.99\n }\n }\n}\n")

    def test_ips_repetidos(self):
        a, b = f5("f5a", self.A), f5("f5b", self.A.replace("/Common/v1", "/Common/outro_nome"))
        rep = lambda m: {r["ip"]: r["level"] for r in f5flow.repeated_ips(a, b, m)}
        self.assertEqual(rep("standalone"), dict.fromkeys(["10.0.0.1", "10.0.0.5", "10.0.0.6", "10.0.0.7", "192.168.1.10"], "alta"))
        self.assertEqual(rep("cluster"), {"10.0.0.1": "", "10.0.0.5": "alta", "10.0.0.6": "", "10.0.0.7": "", "192.168.1.10": "alta"})
        self.assertEqual(set(rep("").values()), {"verificar"})
        self.assertEqual(f5flow.repeated_ips(a, b, "standalone")[0]["vs"], ["vs:/Common/outro_nome", "vs:/Common/v1"])

    def test_ip_de_objetos_de_tipos_diferentes_e_route_domain(self):
        a = f5("f5a", "ltm virtual /Common/v {\n destination /Common/10.0.0.1:443\n}\nltm virtual /Common/w {\n destination /Common/10.0.0.2%1:443\n}\n")
        b = f5("f5b", "net self /Common/s {\n address 10.0.0.1/24\n}\nltm virtual /Common/w {\n destination /Common/10.0.0.2%2:443\n}\n")
        self.assertEqual([(r["ip"], r["level"]) for r in f5flow.repeated_ips(a, b, "standalone")], [("10.0.0.1", "alta"), ("10.0.0.2", "media")])


class Segredos(unittest.TestCase):
    def test_mascara(self):
        for s in ('password hunter2x', 'passphrase "um dois"', ' secret $M$ab$xxxxyyyy', 'set api_key "k-998877"', 'set static::senha abc123x',
                  'if { [HTTP::header "X-Token"] eq "t0k3nfixo" } {', 'HTTP::header insert Authorization "Basic dXNlcjpwYXNz"',
                  'HTTP::cookie insert name "token" value "valorfixo"', 'set u "https://joao:s3nh4@x.exemplo.com/"', 'send "GET /?token=zzz999 HTTP/1.1"',
                  'AES::encrypt "AES 128 00112233445566778899aabbccddeeff" $x', 'set k [CRYPTO::sign -alg hmac-sha1 -key "chavefixa1" $x]',
                  '-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----'):
            m = f5flow.mask_secrets(s)
            self.assertIn("***", m, s)
            self.assertFalse(re.search(r"hunter2x|um dois|xxxxyyyy|998877|abc123x|t0k3n|dXNlcj|valorfixo|s3nh4|zzz999|00112233|chavefixa|MIIabc", m), m)
            self.assertEqual((m.count("\n"), m.count("{"), m.count("}")), (s.count("\n"), s.count("{"), s.count("}")))

    def test_mantem_o_que_nao_e_segredo(self):
        for s in ("passphrase none", "set token [HTTP::cookie token]", "key /Common/loja_2025.key", 'if { $token eq "" } {', "pool /Common/token_pool",
                  "class match $token equals dg_tokens", "cert /Common/loja_2025.crt", "HTTP::path /app",
                  "STREAM::expression {@http://x.exemplo.com:80@https://x.exemplo.com@}"):
            self.assertEqual(f5flow.mask_secrets(s), s)

    def test_data_group_de_tokens(self):
        cfg = f5flow.F5Config()
        cfg.load("x", "ltm data-group internal /Common/dg_api_token {\n    records {\n        k1valor {\n            data d1valor\n        }\n    }\n    type string\n}\n")
        self.assertNotIn("1valor", cfg.datagroups["/Common/dg_api_token"]["raw"] + str(cfg.datagroups["/Common/dg_api_token"]["records"]))


def executa(*args):
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        f5flow.main(list(args))


def qkview(path, conf, base, mtime=1900000000):
    with tarfile.open(str(path), "w:gz") as tf:
        for name, text in (("config/bigip.conf", conf), ("config/bigip_base.conf", base)):
            ti = tarfile.TarInfo(name)
            ti.size, ti.mtime = len(text.encode()), mtime
            tf.addfile(ti, io.BytesIO(text.encode()))


class Saida(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = Path(d.name)
        qkview(self.d / "lojaA.qkview", LOJA, BASE)
        qkview(self.d / "lojaB.qkview", LOJA.replace("200.100.50.10", "200.100.50.20"), BASE.replace("bigip-a", "bigip-b"))

    def gera(self, *extra):
        out = self.d / "x.html"
        executa(str(self.d / "lojaA.qkview"), "-o", str(out), *extra)
        page = out.read_text(encoding="utf-8")
        return page, json.loads(re.search(r"<script>const DATA = (.*?);</script>", page).group(1).replace("<\\/", "</"))

    def test_identificacao(self):
        page, data = self.gera()
        ident = dict(data["meta"]["ident"])
        self.assertEqual((ident["Equipamento"], ident["Versao"], ident["Origem"]), ("bigip-a.exemplo.com.br", "BIG-IP 17.1.0", "lojaA.qkview"))
        self.assertRegex(ident["Data do qkview"], r"^1[78]/03/2030 ")
        self.assertRegex(data["meta"]["file"], r"^bigip-a.exemplo.com.br_2030-03-1[78]$")

    def test_html_sem_dependencia_externa(self):
        page, _d = self.gera()
        self.assertFalse(re.search(r"<(?:script|link)[^>]+(?:src|href)=", page))
        self.assertNotIn("unpkg", page)

    def test_dois_qkviews_comparam(self):
        out = self.d / "c.html"
        executa(str(self.d / "lojaA.qkview"), str(self.d / "lojaB.qkview"), "-o", str(out))
        page = out.read_text(encoding="utf-8")
        data = json.loads(re.search(r"<script>const DATA = (.*?);</script>", page).group(1).replace("<\\/", "</"))
        self.assertEqual(data["compare"]["idents"][1][0][1], "bigip-b.exemplo.com.br")
        self.assertEqual([d["name"] for d in data["compare"]["groups"][0]["ip"]], ["vs_loja"])
        # cada equipamento com o seu proprio mapa, sem misturar objetos de mesmo nome
        dest = lambda d: next(v["dest"] for v in d["vsList"] if v["name"] == "vs_loja")
        self.assertEqual((dest(data), dest(data["other"])), ("200.100.50.10:443", "200.100.50.20:443"))

    def test_sem_config(self):
        page, data = self.gera("--sem-config", "--comparar", str(self.d / "lojaB.qkview"))
        self.assertFalse([n for n in data["nodes"] + data["other"]["nodes"] if {"raw", "code"} & set(n["info"])])
        self.assertFalse(any(o["a"] or o["b"] or o["ip"] for o in data["compare"]["objects"].values()))
        self.assertNotIn("STREAM::expression {", page.split("const DATA")[1])
        self.assertFalse(any(d["a"] or d["ip"] for g in data["compare"]["groups"] for d in g["diff"] + g["ip"]))

    def test_segredo_nao_chega_a_nenhuma_saida(self):
        self.gera("--csv", str(self.d / "x.csv"), "--json", str(self.d / "x.json"))
        for f in ("x.html", "x.csv", "x.json"):
            self.assertFalse(re.search(r"abc123segredo|c2VuaGE6|abcdefgh==", (self.d / f).read_text(encoding="utf-8")), f)

    def test_anonimizar(self):
        nat, dns = self.d / "nat.csv", self.d / "dns.csv"
        nat.write_text("nome,ip_publico,porta_publica,ip_interno,porta_interna,dispositivo\nvip_loja,200.1.2.3,443,10.30.0.53,53,FW-Loja\n", encoding="utf-8")
        dns.write_text("fqdn,ip\nloja.exemplo.com.br,200.100.50.10\n", encoding="utf-8")
        page, data = self.gera("--anonimizar", "--nat-csv", str(nat), "--fqdns", str(dns), "--csv", str(self.d / "x.csv"),
                               "--json", str(self.d / "x.json"), "--comparar", str(self.d / "lojaB.qkview"))
        mapa = page.split("const DATA")[1].split("</script>")[0]
        for texto in (mapa, (self.d / "x.csv").read_text(encoding="utf-8"), (self.d / "x.json").read_text(encoding="utf-8")):
            self.assertFalse(re.findall(r"(?i)loja|estoque|checkout|alfa|exemplo\.com|velho|200\.100\.50|10\.20\.0|10\.30\.0|10\.9\.9|200\.1\.2", texto))
        _p, normal = self.gera("--nat-csv", str(nat), "--fqdns", str(dns))
        forma = lambda d: sorted(n["type"] for n in d["nodes"])
        self.assertEqual(forma(data), forma(normal))  # mesmo mapa, outros nomes
        self.assertEqual(sorted(v["exposure"].split(" (")[0] for v in data["vsList"]), sorted(v["exposure"].split(" (")[0] for v in normal["vsList"]))
        self.assertTrue(all(len(v["fqdns"]) == len(w["fqdns"]) for v, w in zip(*(sorted(d["vsList"], key=lambda x: x["exposure"]) for d in (data, normal)))))


class Anonimizacao(unittest.TestCase):
    def test_consistente(self):
        a = f5flow.Anonymizer()
        self.assertEqual(a.text("pool_loja").replace("pool_", ""), a.text("vs_loja_443")[3:-4])
        self.assertEqual(a.text("loja.exemplo.com.br"), a.text("x loja.exemplo.com.br")[2:])
        self.assertNotEqual(a.text("vs_loja"), a.text("vs_LOJA"))
        self.assertTrue(a.text("www.loja.gov.br").endswith(".example"))
        self.assertEqual(a.text("HTTP::header value least-connections-member 0.0.0.0 255.255.255.0"),
                         "HTTP::header value least-connections-member 0.0.0.0 255.255.255.0")

    def test_mantem_as_palavras_que_o_script_procura(self):
        src = Path(f5flow.__file__).read_text(encoding="utf-8")
        keys = re.findall(r'(?:kv1?|sub|listed)\([^,()]+, "([\w.-]+)"', src)
        keys += [w for t in re.findall(r"t[23] (?:==|in) \((.*?)\):", src) for w in re.findall(r'"([\w-]+)"', t)]
        keys += [w for _t, ps in f5flow.COMPARE for p in ps for w in p.split()] + list(f5flow.BUILTIN_PROFILES) + list(f5flow.SERVICES)
        keys += ["if elseif else switch default while foreach catch after return set log contains starts_with ends_with equals matches",
                 "http-uri http-host http-status http-reply redirect location forward select reset shutdown client-accepted ssl-client-hello",
                 "context clientside serverside least-connections-member round-robin first-match all-match best-match user-disabled user-down"]
        self.assertGreater(len(keys), 60)
        a = f5flow.Anonymizer()
        self.assertEqual([k for k in keys if a.text(k) != k], [])

    def test_ips(self):
        a = f5flow.Anonymizer()
        net, ip = a.text("10.55.66.0/24"), a.text("10.55.66.7%2")
        self.assertTrue(f5flow.ip_in(ip, net))
        self.assertTrue(net.endswith(".0/24"))
        self.assertTrue(a.text("10.55.66.5/24").endswith(".5/24"))  # self IP: dois diferentes nao podem virar o mesmo
        self.assertTrue(f5flow.ip_in(a.text("10.55.99.1"), a.text("10.55.0.0/16")))
        self.assertTrue(a.text("172.20.1.1").startswith(("172.1", "172.2", "172.3")))
        self.assertTrue(a.text("200.10.20.30").startswith("198.1"))
        self.assertTrue(a.text("2804:14c::1").startswith("2001:db8::"))

    def test_nome_acentuado_e_numeros(self):
        a = f5flow.Anonymizer()
        self.assertNotIn("ação", a.text("# cadastro da Praça ação 12345678901"))
        self.assertNotIn("12345678901", a.text("12345678901"))


if __name__ == "__main__":
    unittest.main()
