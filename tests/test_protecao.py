"""Testes da leitura de AFM/WAF e dos pontos desprotegidos.

Uso: python -m unittest discover tests
"""
import io
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import f5flow  # noqa: E402


def build(*confs):
    cfg = f5flow.F5Config()
    for i, c in enumerate(confs):
        cfg.load("conf%d" % i, c)
    return f5flow.Builder(cfg).build()


def protection(b, vs="/Common/vs"):
    return b.g.nodes["vs:" + vs]["info"]["protection"]


def layer(p, name):
    return next(l for l in p["layers"] if l[0].startswith(name))


def gaps(p):
    return " | ".join(g[1] for g in p["gaps"])


def vs(extra="", ip="10.0.0.1", profiles="/Common/http { }\n/Common/clientssl { }\n/Common/websecurity { }"):
    return ("ltm pool /Common/p {\n members {\n /Common/a:80 {\n address 10.1.0.1\n }\n }\n}\n"
            "ltm virtual /Common/vs {\n destination /Common/%s:443\n pool /Common/p\n"
            " profiles {\n%s\n }\n%s\n}\n" % (ip, profiles, extra))


def l7(rules, strategy="first-match"):
    return "ltm policy /Common/l7 {\n rules {\n%s\n }\n strategy /Common/%s\n}\n" % (rules, strategy)


WAF_ALL = "default {\n actions {\n 0 {\n asm\n enable\n policy /Common/w\n }\n }\n ordinal 9\n }\n"
USE_L7 = "policies {\n /Common/l7 { }\n }"
ASM = "asm policy /Common/w {\n active\n blocking-mode %s\n}\n"
DROP_ALL = "resto {\n action drop\n ip-protocol any\n log yes\n }\n"


def fw(name, rules):
    return "security firewall policy /Common/%s {\n rules {\n%s\n }\n}\n" % (name, rules)


class Waf(unittest.TestCase):
    def test_sem_waf(self):
        p = protection(build(vs()))
        self.assertEqual(layer(p, "WAF")[1], "falta")
        self.assertIn("Sem WAF", gaps(p))

    def test_bloqueio_em_todo_o_trafego(self):
        p = protection(build(vs(USE_L7), l7(WAF_ALL), ASM % "enabled"))
        self.assertEqual(layer(p, "WAF")[1], "ok")
        self.assertFalse([g for g in p["gaps"] if g[0] == "alta"])

    def test_transparente(self):
        p = protection(build(vs(USE_L7), l7(WAF_ALL), ASM % "disabled"))
        self.assertIn("modo transparente", gaps(p))

    def test_regra_anterior_sem_waf(self):
        api = ("api {\n actions {\n 0 {\n forward\n select\n pool /Common/p\n }\n }\n"
               " conditions {\n 0 {\n http-uri\n path\n values { /api }\n }\n }\n ordinal 1\n }\n")
        p = protection(build(vs(USE_L7), l7(api + WAF_ALL), ASM % "enabled"))
        self.assertIn("regra 'api'", gaps(p))
        p = protection(build(vs(USE_L7), l7(api + WAF_ALL, "all-match"), ASM % "enabled"))
        self.assertNotIn("regra 'api'", gaps(p))

    def test_irule_desliga(self):
        rule = 'ltm rule /Common/r {\nwhen HTTP_REQUEST {\n if { [HTTP::uri] eq "/x" } {\n  ASM::disable\n }\n}\n}\n'
        b = build(vs(USE_L7 + "\nrules {\n /Common/r\n }"), l7(WAF_ALL), ASM % "enabled", rule)
        self.assertIn("iRule r, linha 3, desliga o WAF", gaps(protection(b)))

    def test_so_redireciona(self):
        b = build("ltm virtual /Common/vs {\n destination /Common/10.0.0.1:80\n profiles {\n /Common/http { }\n }\n"
                  " rules {\n /Common/_sys_https_redirect\n }\n}\n")
        self.assertEqual(layer(protection(b), "WAF")[1], "na")


class Afm(unittest.TestCase):
    def test_sem_politica(self):
        self.assertEqual(layer(protection(build(vs())), "Firewall")[1], "verificar")  # sem bigip_base nao da para saber
        base = "sys global-settings {\n hostname f5.exemplo.com.br\n}\nnet route-domain /Common/0 {\n id 0\n}\n"
        self.assertEqual(layer(protection(build(vs(), base)), "Firewall")[1], "falta")

    def test_staged_nao_protege(self):
        p = protection(build(vs("fw-staged-policy /Common/f"), fw("f", DROP_ALL)))
        self.assertIn("staged", gaps(p))
        self.assertEqual(layer(p, "Firewall")[1], "parcial")

    def test_bloqueio_final(self):
        p = protection(build(vs("fw-enforced-policy /Common/f"), fw("f", DROP_ALL)))
        self.assertEqual(layer(p, "Firewall")[1], "ok")

    def test_libera_tudo(self):
        p = protection(build(vs("fw-enforced-policy /Common/f"), fw("f", "tudo {\n action accept\n ip-protocol any\n }")))
        self.assertIn("'tudo'", gaps(p))

    def test_global_e_route_domain_da_particao(self):
        base = ("security firewall global-rules {\n enforced-policy /Common/g\n}\n"
                "net route-domain /Common/rd5 {\n id 5\n fw-enforced-policy /Common/f\n}\n"
                "auth partition App {\n default-route-domain 5\n}\n")
        b = build(vs().replace("/Common/vs ", "/App/vs "), base, fw("g", ""), fw("f", DROP_ALL))
        p = protection(b, "/App/vs")
        self.assertEqual([a["ctx"] for a in p["afm"]], ["global", "route domain 5"])
        self.assertEqual(layer(p, "Firewall")[1], "parcial")  # politica global vazia

    def test_rule_list_e_listas_aninhadas(self):
        conf = ("security firewall rule-list /Common/rl {\n rules {\n a {\n action reject\n source {\n address-lists {\n"
                " /Common/l1\n }\n }\n }\n }\n}\n"
                "security firewall address-list /Common/l1 {\n address-lists {\n /Common/l2\n }\n}\n"
                "net address-list /Common/l2 {\n addresses {\n 192.0.2.0/24 { }\n }\n address-lists {\n /Common/l1\n }\n}\n")
        b = build(vs("fw-enforced-policy /Common/f"), fw("f", "x {\n rule-list /Common/rl\n }"), conf)
        r = b.g.nodes["afm:/Common/f"]["info"]["rules"][0]
        self.assertEqual((r["name"], r["action"]), ("x > a", "reject"))
        self.assertIn("192.0.2.0/24", r["src"])

    def test_politica_ausente(self):
        b = build(vs("fw-enforced-policy /Common/nao_ha"))
        self.assertIn("Politica AFM referenciada mas nao encontrada: /Common/nao_ha", b.alerts)
        self.assertIn("Nao foi possivel conferir", gaps(protection(b)))


class QkviewReal(unittest.TestCase):
    """Casos vistos em configuracao real, com dados ficticios."""

    def test_modo_do_waf_desconhecido_nao_e_ok(self):
        b = build(vs(USE_L7), l7(WAF_ALL), "asm policy /Common/w {\n active\n encoding utf-8\n}\n")
        self.assertEqual(layer(protection(b), "WAF")[1], "verificar")
        self.assertTrue([a for a in b.alerts if "waf.json" in a])

    def test_modo_do_waf_em_arquivo_complementar(self):
        curto = "asm policy /App/w {\n active\n encoding utf-8\n}\n"
        extra = "asm policy App/w {\n active\n blocking-mode %s\n encoding utf-8\n}\n"
        rules = l7(WAF_ALL.replace("/Common/w", "/App/w"))
        for mode, st in (("enabled", "ok"), ("disabled", "parcial")):
            for confs in ((curto, extra % mode), (extra % mode, curto)):
                self.assertEqual(layer(protection(build(vs(USE_L7), rules, *confs)), "WAF")[1], st)

    def test_modo_do_waf_de_varias_particoes_no_mesmo_arquivo(self):
        cfg = f5flow.F5Config()
        bloco = "asm policy %s {\n active\n blocking-mode %s\n description none\n}\n"
        cfg.load("waf.txt", bloco % ("/Common/w", "enabled") + bloco % ("/App/w", "disabled"))
        self.assertEqual({n: p["mode"] for n, p in cfg.asm_policies.items()}, {"/Common/w": "enabled", "/App/w": "disabled"})

    def test_complemento_so_com_o_modo_mantem_politica_inativa(self):
        curto = "asm policy /App/w {\n encoding utf-8\n inactive\n}\n"
        modo = "asm policy /App/w {\n    blocking-mode enabled\n}\n"
        for confs in ((curto, modo), (modo, curto)):
            cfg = f5flow.F5Config()
            for c in confs:
                cfg.load("x", c)
            self.assertEqual((cfg.asm_policies["/App/w"]["mode"], cfg.asm_policies["/App/w"]["inactive"]), ("enabled", True))

    def test_modo_do_waf_pela_api_rest(self):
        cfg = f5flow.F5Config()
        cfg.load("waf.json", '{"items": [{"fullPath": "/App/a", "enforcementMode": "blocking", "active": true},'
                             ' {"fullPath": "/Lab/b", "enforcementMode": "transparent", "active": false}, {"fullPath": "/Lab/c"}]}')
        self.assertEqual({n: (p["mode"], p["inactive"]) for n, p in cfg.asm_policies.items()},
                         {"/App/a": ("enabled", False), "/Lab/b": ("disabled", True), "/Lab/c": ("", False)})

    def test_asm_profile_nao_e_defesa_contra_bots(self):
        prof = "/Common/http { }\n/Common/ASM_w { }"
        b = build(vs(profiles=prof), "security bot-defense asm-profile /Common/ASM_w {\n}\n")
        self.assertEqual(layer(protection(b), "Defesa")[1], "falta")
        self.assertIn("defesa contra bots", gaps(protection(b)))
        self.assertIn("interno da politica ASM", str(b.g.nodes["vs:/Common/vs"]["info"]["fields"]))
        b = build(vs(profiles=prof), "security bot-defense profile /Common/ASM_w {\n}\n")
        self.assertEqual(layer(protection(b), "Defesa")[1], "ok")

    def test_irule_que_descarta_por_ip(self):
        rule = ("ltm rule /Common/r {\nwhen FLOW_INIT {\n if { [class match [IP::remote_addr] equals dg] } {\n"
                "  drop\n }\n}\n}\n")
        p = protection(build(vs("rules {\n /Common/r\n }"), rule))
        self.assertIn("FLOW_INIT", layer(p, "Bloqueio por iRule")[2])
        self.assertIn("A iRule r descarta", gaps(p))

    def test_tls_antigo(self):
        def achado(body, extra=""):
            c = "ltm profile client-ssl /Common/c {\n%s\n}\n" % body
            p = protection(build(vs(profiles="/Common/http { }\n/Common/c { }"), c, extra))
            return next((g for g in p["gaps"] if "nao desabilita TLS" in g[1]), None)
        self.assertIn("TLS 1.0 e 1.1", achado("options { dont-insert-empty-fragments no-tlsv1.3 }")[1])
        self.assertIn("TLS 1.1.", achado("options { no-tlsv1 }")[1])
        self.assertIsNone(achado("options { no-tlsv1 no-tlsv1.1 }"))
        self.assertIsNone(achado("ciphers DEFAULT:!TLSv1:!TLSv1_1"))
        self.assertIsNone(achado("ciphers ECDHE+TLSv1_2:TLSv1_3"))
        self.assertEqual(achado("cipher-group /Common/g")[0], "baixa")
        pai = "ltm profile client-ssl /Common/pai {\n options { no-tlsv1 no-tlsv1.1 }\n}\n"
        self.assertIsNone(achado("defaults-from /Common/pai", pai))


def rule(name, code):
    return "ltm rule /Common/%s {\n%s\n}\n" % (name, code)


def passos(b, vs="/Common/vs"):
    return [(s["event"], s["title"].split()[-1]) for s in b.g.nodes["vs:" + vs]["info"]["steps"]]


class OrdemDeExecucao(unittest.TestCase):
    def test_eventos_policy_waf_e_pool(self):
        b = build(vs("fw-enforced-policy /Common/f\n" + USE_L7 + "\nrules {\n /Common/r1\n /Common/r2\n }"),
                  l7(WAF_ALL), ASM % "enabled", fw("f", DROP_ALL),
                  rule("r1", "when HTTP_RESPONSE {\n log local0. x\n}\nwhen HTTP_REQUEST {\n pool p\n}"),
                  rule("r2", "when CLIENTSSL_HANDSHAKE {\n log local0. x\n}\nwhen FLOW_INIT {\n drop\n}"))
        self.assertEqual(passos(b), [
            ("FLOW_INIT", "r2"), ("AFM virtual server", "f"), ("TLS com o cliente", "clientssl"), ("CLIENTSSL_HANDSHAKE", "r2"),
            ("HTTP_REQUEST", "l7"),
            ("HTTP_REQUEST", "r1"), ("WAF inspeciona", "w"), ("Balanceamento", "p"), ("HTTP_RESPONSE", "r1")])
        steps = b.g.nodes["vs:/Common/vs"]["info"]["steps"]
        self.assertEqual([len(s["branches"]) for s in steps], [1, 0, 0, 0, 1, 1, 0, 1, 0])

    def test_priority_e_ordem_no_vs(self):
        corpo = "when HTTP_REQUEST%s {\n log local0. x\n}"
        b = build(vs("rules {\n /Common/a\n /Common/b\n /Common/c\n /Common/d\n }"),
                  rule("a", "priority 900\n" + corpo % ""), rule("b", corpo % ""), rule("c", corpo % " priority 100"), rule("d", corpo % ""))
        self.assertEqual([n for _e, n in passos(b)][1:], ["c", "b", "d", "a", "p"])

    def test_blocos_ignoram_comentario_e_rule_init(self):
        code = "when RULE_INIT {\n set static::x 1\n}\n# when CLIENT_CLOSED {\n#}\nwhen HTTP_REQUEST {\n event disable all\n}"
        self.assertEqual([(x["event"], bool(x["stops"])) for x in f5flow.irule_blocks(code)], [("RULE_INIT", False), ("HTTP_REQUEST", True)])
        b = build(vs("rules {\n /Common/r\n }"), rule("r", code))
        self.assertEqual(passos(b)[1:], [("HTTP_REQUEST", "r"), ("Balanceamento", "p")])

    def test_policy_de_resposta_vem_depois_do_pool(self):
        resp = "h {\n actions {\n 0 {\n http-header\n response\n insert\n name X\n }\n }\n ordinal 1\n }\n"
        self.assertEqual(passos(build(vs(USE_L7), l7(resp))), [
            ("TLS com o cliente", "clientssl"), ("Balanceamento", "p"), ("HTTP_RESPONSE", "l7")])

    def test_csv_segue_os_passos(self):
        b = build(vs("rules {\n /Common/a\n /Common/b\n }"), rule("a", "when HTTP_REQUEST {\n reject\n}"), rule("b", "when FLOW_INIT {\n drop\n}"))
        self.assertEqual([(f["mecanismo"], f["objeto"]) for f in b.flows],
                         [("1. iRule", "/Common/b"), ("3. iRule", "/Common/a"), ("default pool", "")])


def asm_xml(rows, antes=""):
    linhas = "".join("   <row>\n    <id>1</id>\n    <name>%s</name>\n%s   </row>\n" % (
        n, "" if f is None else "    <flg_disable_rejects>%s</flg_disable_rejects>\n" % f) for n, f in rows)
    return ("<ASM>\n%s  <PL_POLICIES>\n%s  </PL_POLICIES>\n  <OUTRA>\n   <row>\n    <name>/App/x</name>\n"
            "    <flg_disable_rejects>0</flg_disable_rejects>\n   </row>\n  </OUTRA>\n" % (antes, linhas)).encode()


class Entrada(unittest.TestCase):
    def carrega(self, arquivos, extra=()):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "x.qkview"
            with tarfile.open(str(q), "w:gz") as tf:
                for nome, dados in arquivos:
                    ti = tarfile.TarInfo(nome)
                    ti.size = len(dados)
                    tf.addfile(ti, io.BytesIO(dados))
            cfg = f5flow.F5Config()
            for label, text in f5flow.load_inputs([str(q)]) + list(extra):
                cfg.load(label, text)
            return cfg

    def test_modo_do_waf_vem_do_qkview(self):
        conf = b"asm policy /App/a {\n active\n}\nasm policy /App/b {\n inactive\n}\nasm policy /App/c {\n active\n}\n"
        xml = asm_xml([("/App/a", 0), ("/App/b", 1), ("/App/c", None)], antes="<lixo & invalido>" * 150000)
        for ordem in (1, -1):
            cfg = self.carrega([("config/bigip.conf", conf), ("asm_module.xml", xml)][::ordem])
            self.assertEqual({n: (p["mode"], p["inactive"]) for n, p in cfg.asm_policies.items()},
                             {"/App/a": ("enabled", False), "/App/b": ("disabled", True), "/App/c": ("", False)})

    def test_tabela_cortada_entre_blocos(self):
        for n in range((1 << 20) - 60, (1 << 20) + 5, 7):
            t = f5flow.asm_table(io.BytesIO(b"x" * n + asm_xml([("/App/a", 0)])))
            self.assertIn("/App/a", t)
            self.assertNotIn("/App/x", t)

    def test_arquivo_complementar_prevalece_sobre_o_qkview(self):
        extra = [("waf.json", '{"items": [{"fullPath": "/App/a", "enforcementMode": "transparent"}]}')]
        cfg = self.carrega([("asm_module.xml", asm_xml([("/App/a", 0)]))], extra)
        self.assertEqual(cfg.asm_policies["/App/a"]["mode"], "disabled")

    def test_qkview_inclui_bigip_base(self):
        with tempfile.TemporaryDirectory() as d:
            q = Path(d) / "x.qkview"
            with tarfile.open(str(q), "w:gz") as tf:
                for n in ("config/bigip.conf", "config/bigip_base.conf", "config/partitions/A/bigip.conf", "config/outro.conf"):
                    ti = tarfile.TarInfo(n)
                    ti.size = 1
                    tf.addfile(ti, io.BytesIO(b"\n"))
            self.assertEqual(len(f5flow.load_inputs([str(q)])), 3)


if __name__ == "__main__":
    unittest.main()
