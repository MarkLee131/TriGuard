"""Payload execution: runs a project method on fixed payloads inside a no-permission sandbox."""
import json
import shutil
import textwrap

import pytest

from triguard.agent.payload_exec import format_results, run_method_on_payloads, surviving_payloads

pytestmark = pytest.mark.skipif(not shutil.which("javac"), reason="needs a JDK")

SRC = textwrap.dedent("""
    package demo;
    import java.nio.file.*;
    public class Norm {
      // strips "../" lexically, but only once: "....//" survives as "../"
      public static String strip(String p) { return p.replace("../", ""); }
      static boolean isSafe(String base, String p) { return (base + "/" + p).startsWith(base); }
      public static String readIt(String p) throws Exception { return new String(Files.readAllBytes(Paths.get(p))); }
      public static String connect(String h) throws Exception { new java.net.Socket(h, 80).close(); return "connected"; }
      public static String spawn(String c) throws Exception { Runtime.getRuntime().exec(c); return "spawned"; }
      public String inst(String p) { return "I:" + p; }
      public static String join(String first, String... more) { return first + "|" + String.join("|", more); }
      private static String root;
      public static void configure(String r) { root = r; }
      public static boolean under(String p) { return p.startsWith(root); }
    }
    abstract class Abs { public String f(String p) { return p; } }
    """)


@pytest.fixture()
def project(tmp_path):
    d = tmp_path / "src" / "main" / "java" / "demo"
    d.mkdir(parents=True)
    (d / "Norm.java").write_text(SRC)
    (tmp_path / "secret.txt").write_text("TOP-SECRET")
    return tmp_path


def _by_arg(res, pos=0):
    return {r["args"][pos]: r for r in res["results"]}


def test_runs_static_method_on_payloads(project):
    res = run_method_on_payloads(str(project), "src/main/java/demo/Norm.java", "strip", ["$PAYLOAD"])
    assert res["loaded_from"] == "compiled from source"
    rows = _by_arg(res)
    assert rows["../x"]["returned"] == "x"
    assert rows["....//x"]["returned"] == "../x"        # the lexical strip is bypassable


def test_private_two_arg_and_base_payloads(project):
    res = run_method_on_payloads(str(project), "src/main/java/demo/Norm.java", "isSafe",
                                 ["/srv/public", "$PAYLOAD"], base="/srv/public")
    rows = _by_arg(res, pos=1)
    assert rows["../x"]["returned"] == "true"            # prefix check without canonicalization
    assert "/srv/publicX/secret" in rows


def test_instance_method(project):
    res = run_method_on_payloads(str(project), "src/main/java/demo/Norm.java", "inst", ["$PAYLOAD"])
    assert _by_arg(res)["../x"]["returned"] == "I:../x"


@pytest.mark.parametrize("method", ["readIt", "connect", "spawn"])
def test_sandbox_denies_file_network_process(project, method):
    arg = str(project / "secret.txt") if method == "readIt" else ("127.0.0.1" if method == "connect" else "id")
    res = run_method_on_payloads(str(project), "src/main/java/demo/Norm.java", method, ["$PAYLOAD"],
                                 extra_payloads=[arg])
    row = _by_arg(res)[arg]
    assert "returned" not in row
    assert "AccessControlException" in row["threw"] or "SecurityException" in row["threw"]


def test_template_validation_and_outside_file(project, tmp_path_factory):
    assert "error" in run_method_on_payloads(str(project), "src/main/java/demo/Norm.java", "isSafe",
                                             ["$PAYLOAD", "$PAYLOAD"])
    other = tmp_path_factory.mktemp("other") / "X.java"
    other.write_text("class X {}")
    assert "error" in run_method_on_payloads(str(project), str(other), "strip", ["$PAYLOAD"])


def test_varargs_method(project):
    res = run_method_on_payloads(str(project), "src/main/java/demo/Norm.java", "join", ["/base", "$PAYLOAD"])
    assert _by_arg(res, pos=1)["../x"]["returned"] == "/base|../x"


def test_setup_runs_inside_sandbox_and_configures_state(project):
    res = run_method_on_payloads(str(project), "src/main/java/demo/Norm.java", "under", ["$PAYLOAD"],
                                 setup=[{"method": "demo.Norm.configure", "args": ["/srv"]}],
                                 extra_payloads=["/srv/ok", "/srvX/secret"])
    assert res["setup"][0].get("ok") is True
    rows = _by_arg(res)
    assert rows["/srv/ok"]["returned"] == "true" and rows["/srvX/secret"]["returned"] == "true"
    denied = run_method_on_payloads(str(project), "src/main/java/demo/Norm.java", "strip", ["$PAYLOAD"],
                                    setup=[{"method": "demo.Norm.readIt", "args": [str(project / "secret.txt")]}])
    assert "threw" in denied["setup"][0] and "TOP-SECRET" not in json.dumps(denied)


def test_literal_call_without_placeholder(project):
    res = run_method_on_payloads(str(project), "src/main/java/demo/Norm.java", "strip", ["a/../b"])
    assert len(res["results"]) == 1 and res["results"][0]["returned"] == "a/b"


def test_uninstantiable_class_reports_error(project):
    res = run_method_on_payloads(str(project), "src/main/java/demo/Norm.java", "f", ["$PAYLOAD"], class_name="demo.Abs")
    assert "error" in res and "instantiate" in res["error"]


def test_surviving_payload_summary(project):
    res = run_method_on_payloads(str(project), "src/main/java/demo/Norm.java", "strip", ["$PAYLOAD"])
    surv = surviving_payloads(res)
    assert "....//x" in surv and "../x" not in surv            # "../x" -> "x" is neutralized
    assert "SURVIVING PAYLOADS" in format_results(res)
    res = run_method_on_payloads(str(project), "src/main/java/demo/Norm.java", "under", ["$PAYLOAD"],
                                 setup=[{"method": "demo.Norm.configure", "args": ["/srv"]}], extra_payloads=["/srvX/s"])
    assert "/srvX/s" in surviving_payloads(res)                  # validator accepted the sibling folder
