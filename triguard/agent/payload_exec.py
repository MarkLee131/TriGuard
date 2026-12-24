"""
Payload execution for guard/normalizer sufficiency checks.

LLMs are unreliable at simulating a project's own path normalizers and validators (e.g. a
`cleanPath` that rewrites `\\` to `/` after a check). This module runs such a method for real on
a FIXED set of attack payloads and reports what each payload becomes. The model never supplies
code: it names a method in the project and an argument template; the harness is generated here.

Requires a JDK that still supports the SecurityManager with -Djava.security.manager=allow
(JDK 12 to 23). Class initializers and the no-argument constructor run before the sandbox is
installed, so use it only on projects whose code you trust, preferably in a container.

Execution model:
  - the target class is loaded from the project's compiled classes (target/classes,
    build/classes/...) or, if absent, compiled from source with `javac -sourcepath <src roots>`;
  - the method is resolved by name and arity (String-compatible parameters, optionally a
    String... varargs tail), the class is initialized, then a SecurityManager with an empty policy
    is installed before any setup call or payload runs, so project code cannot touch files,
    network or processes;
  - each call is bounded by a per-process timeout and a small heap.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess as sp
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence

PAYLOADS: Dict[str, List[str]] = {
    "path": [
        "../x", "..\\x", "a/../../x", "..\\..\\x", "/..\\..\\etc/passwd",
        "%2e%2e%2fx", "%2e%2e/x", "..%2fx", "%252e%252e%252fx", "..%5cx",
        "/etc/passwd", "\\etc\\passwd", "x:\\..\\..\\x", "x:/../../x", "file:/etc/passwd",
        "..;/x", "....//x", ".../x", "./../x", "a/./../../x", "\u002e\u002e/x",
    ],
    "xss": [
        "<script>alert(1)</script>", "\"><svg onload=alert(1)>", "' onmouseover=alert(1) '",
        "javascript:alert(1)", "&lt;script&gt;", "<img src=x onerror=alert(1)>",
        "%3Cscript%3Ealert(1)%3C/script%3E",
    ],
}

_PLACEHOLDER = "$PAYLOAD"
_CLASS_DIRS = ("target/classes", "build/classes/java/main", "build/classes/kotlin/main", "out/production")
_SRC_ROOTS = ("src/main/java",)

_HARNESS = r"""
import java.lang.reflect.*;
import java.security.*;
import java.util.*;

public class TriGuardPayloadHarness {
  static String q(Object o) {
    if (o == null) return "null";
    String s = String.valueOf(o);
    StringBuilder b = new StringBuilder("\"");
    for (char c : s.toCharArray()) {
      if (c == '"' || c == '\\') b.append('\\').append(c);
      else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
      else b.append(c);
    }
    return b.append('"').toString();
  }
  // Resolve `name` taking `arity` String arguments: exact String-compatible parameters, or
  // String-compatible fixed parameters followed by a String... varargs tail.
  static Method find(Class<?> c, String name, int arity) {
    for (Class<?> k = c; k != null; k = k.getSuperclass())
      for (Method x : k.getDeclaredMethods()) {
        if (!x.getName().equals(name)) continue;
        Class<?>[] ps = x.getParameterTypes();
        int fixed = x.isVarArgs() ? ps.length - 1 : ps.length;
        if (x.isVarArgs() ? (arity < fixed || !ps[fixed].getComponentType().isAssignableFrom(String.class)) : arity != fixed) continue;
        boolean ok = true;
        for (int i = 0; i < fixed; i++) ok &= ps[i].isAssignableFrom(String.class);
        if (ok) return x;
      }
    return null;
  }
  static Object[] pack(Method m, String[] args) {
    if (!m.isVarArgs()) return Arrays.copyOf(args, args.length, Object[].class);
    int fixed = m.getParameterCount() - 1;
    Object[] av = new Object[fixed + 1];
    System.arraycopy(args, 0, av, 0, fixed);
    av[fixed] = Arrays.copyOfRange(args, fixed, args.length);
    return av;
  }
  static String err(Throwable t) { if (t instanceof InvocationTargetException) t = t.getCause(); return q(t.getClass().getName() + ": " + t.getMessage()); }
  public static void main(String[] a) throws Throwable {
    // argv: cls name arity nSetup {setupCls setupMethod n arg*}* callArgs...
    String cls = a[0], name = a[1];
    int arity = Integer.parseInt(a[2]), nSetup = Integer.parseInt(a[3]), i = 4;
    List<String[]> setup = new ArrayList<>();
    for (int s = 0; s < nSetup; s++) {
      int n = Integer.parseInt(a[i + 2]);
      String[] e = new String[n + 2]; e[0] = a[i]; e[1] = a[i + 1];
      System.arraycopy(a, i + 3, e, 2, n); setup.add(e); i += 3 + n;
    }
    List<String[]> calls = new ArrayList<>();
    for (; i < a.length; i += arity) calls.add(Arrays.copyOfRange(a, i, i + arity));
    ClassLoader cl = TriGuardPayloadHarness.class.getClassLoader();
    Method m; Object self = null;
    try {
      Class<?> c = Class.forName(cls, true, cl);
      m = find(c, name, arity);
      if (m == null) { System.out.println("{\"error\":" + q("no method " + name + " taking " + arity + " String argument(s) in " + cls) + "}"); return; }
      m.setAccessible(true);
      if (!Modifier.isStatic(m.getModifiers())) {
        Constructor<?> k = c.getDeclaredConstructor(); k.setAccessible(true); self = k.newInstance();
      }
    } catch (Throwable t) { System.out.println("{\"error\":" + q("cannot load/instantiate " + cls + ": " + err(t)) + "}"); return; }
    // Resolve setup methods (reflection only) BEFORE the sandbox; invoke them inside it.
    Method[] sms = new Method[setup.size()]; String[] serr = new String[setup.size()];
    for (int s = 0; s < setup.size(); s++) {
      String[] e = setup.get(s);
      try {
        Method sm = find(Class.forName(e[0], true, cl), e[1], e.length - 2);
        if (sm == null || !Modifier.isStatic(sm.getModifiers())) serr[s] = "no static " + e[1] + " taking " + (e.length - 2) + " String argument(s)";
        else { sm.setAccessible(true); sms[s] = sm; }
      } catch (Throwable t) { serr[s] = "cannot load " + e[0] + ": " + err(t); }
    }
    System.out.println("{\"method\":" + q(m.toGenericString()) + "}");
    // From here on ALL project code (setup calls included) runs with no permissions:
    // no file, network or process access.
    Policy.setPolicy(new Policy() {
      public boolean implies(ProtectionDomain d, Permission p) { return p instanceof PropertyPermission && p.getActions().equals("read"); }
    });
    System.setSecurityManager(new SecurityManager());
    for (int s = 0; s < setup.size(); s++) {
      String[] e = setup.get(s); String r;
      if (sms[s] == null) r = "\"error\":" + q(serr[s]);
      else try { sms[s].invoke(null, pack(sms[s], Arrays.copyOfRange(e, 2, e.length))); r = "\"ok\":true"; }
           catch (Throwable t) { r = "\"threw\":" + err(t); }
      System.out.println("{\"setup\":" + q(e[0] + "." + e[1]) + "," + r + "}");
    }
    for (String[] args : calls) {
      String out;
      try { out = "\"returned\":" + q(m.invoke(self, pack(m, args))); }
      catch (Throwable t) { out = "\"threw\":" + err(t); }
      System.out.println("{\"args\":[" + String.join(",", Arrays.stream(args).map(TriGuardPayloadHarness::q).toArray(String[]::new)) + "]," + out + "}");
    }
  }
}
"""


def _java_bin(name: str) -> Optional[str]:
    home = os.environ.get("TRIGUARD_JAVA_HOME") or os.environ.get("JAVA_HOME")
    if home and (Path(home) / "bin" / name).exists():
        return str(Path(home) / "bin" / name)
    return shutil.which(name)


def _find_dirs(root: Path, suffixes: Sequence[str], limit: int = 200) -> List[Path]:
    out: List[Path] = []
    for dirpath, dirnames, _ in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", ".idea")]
        p = Path(dirpath)
        rel = p.relative_to(root).as_posix()
        if any(rel == s or rel.endswith("/" + s) for s in suffixes):
            out.append(p)
            dirnames[:] = []
            if len(out) >= limit:
                break
    return out


_CACHE = Path(os.environ.get("TRIGUARD_CACHE", Path.home() / ".cache" / "triguard")) / "depcp"


def _dependency_classpath(root: Path, src: Path, timeout: int = 180) -> List[str]:
    """Third-party jars for the source file's Maven module, resolved OFFLINE from the local
    repository (the build already downloaded them) and cached per module. Empty if unavailable."""
    mvn = shutil.which("mvn")
    if not mvn:
        return []
    mods, d = [], src.parent
    while True:
        if (d / "pom.xml").exists():
            mods.append(d)
        if d == root or root not in d.parents:
            break
        d = d.parent
    for mod in mods[:1] + ([root] if root not in mods[:1] and (root / "pom.xml").exists() else []):
        key = re.sub(r"[^\w.-]", "_", str(mod))[-180:]
        cached = _CACHE / f"{key}.txt"
        if not cached.exists():
            _CACHE.mkdir(parents=True, exist_ok=True)
            out = _CACHE / f"{key}.tmp"
            try:
                r = sp.run([mvn, "-o", "-q", "-B", "dependency:build-classpath", f"-Dmdep.outputFile={out}",
                            "-Dmdep.includeScope=runtime"], cwd=str(mod), capture_output=True, text=True, timeout=timeout)
            except sp.TimeoutExpired:
                continue
            if r.returncode != 0 or not out.exists():
                continue
            out.replace(cached)
        jars = [j for j in cached.read_text().strip().split(os.pathsep) if j]
        if jars:
            return jars
    return []


def _class_name(src: Path) -> str:
    text = src.read_text(errors="replace")
    m = re.search(r"^\s*package\s+([\w.]+)\s*;", text, re.M)
    return (m.group(1) + "." if m else "") + src.stem


def run_method_on_payloads(project_root: str, file_path: str, method_name: str,
                           arg_template: Sequence[str], kind: str = "path",
                           class_name: Optional[str] = None, base: Optional[str] = None,
                           extra_payloads: Sequence[str] = (), setup: Sequence[Dict] = (),
                           timeout: int = 60) -> Dict:
    """Run `method_name` of the class in `file_path` once per payload; see module docstring.

    `setup`: static String-argument calls run first (inside the sandbox) to configure global
    state the method reads, e.g. [{"method": "com.example.StaticFiles.setBaseFolder",
    "args": ["public"]}]. An `arg_template` without "$PAYLOAD" is run once, as literal arguments.
    """
    java, javac = _java_bin("java"), _java_bin("javac")
    if not java or not javac:
        return {"error": "java/javac not found (set TRIGUARD_JAVA_HOME or JAVA_HOME)"}
    root = Path(project_root).resolve()   # absolute: the JVM runs with cwd = a temp dir
    src = ((root / file_path) if not Path(file_path).is_absolute() else Path(file_path)).resolve()
    if not src.exists():
        return {"error": f"source file not found: {file_path}"}
    try:
        src.relative_to(root)
    except ValueError:
        return {"error": "file must be inside the project"}
    template = [str(a) for a in (list(arg_template) or [_PLACEHOLDER])]
    n_ph = sum(a.count(_PLACEHOLDER) for a in template)
    if n_ph > 1:
        return {"error": f"arg_template may contain {_PLACEHOLDER} at most once, e.g. [\"{_PLACEHOLDER}\"] or [\"/base\", \"{_PLACEHOLDER}\"]"}
    if n_ph == 0:
        payloads = [None]          # literal call: the template itself is the argument list
    else:
        payloads = list(PAYLOADS.get(kind, PAYLOADS["path"])) + [p for p in extra_payloads if isinstance(p, str)]
        if base and kind == "path":
            b = base.rstrip("/\\")
            payloads += [b + "X/secret", b + "../x", b + "/../x"]
        payloads = list(dict.fromkeys(payloads))[:60]
    setup_argv: List[str] = []
    for e in list(setup)[:5]:
        fq, args = str(e.get("method", "")), [str(x) for x in (e.get("args") or [])]
        if "." not in fq:
            return {"error": f"setup method must be fully qualified (pkg.Class.method): {fq!r}"}
        c, mname = fq.rsplit(".", 1)
        setup_argv += [c, mname, str(len(args))] + args
    cls = class_name or _class_name(src)

    class_dirs = _find_dirs(root, _CLASS_DIRS)
    work = Path(tempfile.mkdtemp(prefix="triguard-payload-"))
    try:
        cp = [str(d) for d in class_dirs] + _dependency_classpath(root, src)
        rel_cls = cls.replace(".", "/") + ".class"
        compiled_from = "project classes"
        if not any((d / rel_cls).exists() for d in class_dirs):
            out = work / "classes"
            out.mkdir()
            srcroots = [str(d) for d in _find_dirs(root, _SRC_ROOTS)] or [str(src.parent)]
            r = sp.run([javac, "-nowarn", "-proc:none", "-implicit:class", "-encoding", "UTF-8", "-d", str(out),
                        "-sourcepath", os.pathsep.join(srcroots), "-cp", os.pathsep.join(cp) or ".", str(src)],
                       capture_output=True, text=True, timeout=timeout)
            if r.returncode != 0:
                return {"error": "compilation failed", "detail": (r.stderr or r.stdout)[-1500:]}
            cp.insert(0, str(out))
            compiled_from = "compiled from source"
        (work / "TriGuardPayloadHarness.java").write_text(_HARNESS)
        r = sp.run([javac, "-nowarn", "-d", str(work), str(work / "TriGuardPayloadHarness.java")],
                   capture_output=True, text=True, timeout=timeout)
        if r.returncode != 0:
            return {"error": "harness compilation failed", "detail": r.stderr[-800:]}
        argv: List[str] = [str(len(list(setup)[:5]))] + setup_argv
        for p in payloads:
            argv += list(template) if p is None else [a.replace(_PLACEHOLDER, p) for a in template]
        r = sp.run([java, "-Xmx128m", "-Xss4m", "-Djava.security.manager=allow", "-Djava.awt.headless=true",
                    "-cp", os.pathsep.join([str(work)] + cp), "TriGuardPayloadHarness", cls, method_name,
                    str(len(template))] + argv,
                   capture_output=True, text=True, timeout=timeout, cwd=str(work),
                   env={"PATH": os.environ.get("PATH", ""), "LANG": "C.UTF-8"})
        rows, meta, setups = [], {}, []
        for line in r.stdout.splitlines():
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if "args" in d:
                rows.append(d)
            elif "setup" in d:
                setups.append(d)
            else:
                meta.update(d)
        if "error" in meta:
            return {"error": meta["error"]}
        if not rows:
            return {"error": "no output", "detail": (r.stderr or r.stdout)[-1500:]}
        return {"class": cls, "method": meta.get("method", method_name), "loaded_from": compiled_from,
                "template": template, "setup": setups, "results": rows}
    except sp.TimeoutExpired:
        return {"error": f"timed out after {timeout}s"}
    finally:
        shutil.rmtree(work, ignore_errors=True)


_DOTDOT = re.compile(r"(^|[/\\])\.\.([/\\]|$)")


def surviving_payloads(res: Dict, base: Optional[str] = None, kind: str = "path") -> List[str]:
    """Payloads whose RETURNED value still carries the attack (deterministic, no LLM judgment).

    path: the result still contains a `..` segment, or (with `base`) is not inside `base`.
    xss:  the result still contains `<` + tag/`script`, a quote-break + `on...=`, or `javascript:`.
    A validator returning `true` also counts as surviving (the input was accepted).
    """
    out = []
    ph = [i for i, a in enumerate(res.get("template", [])) if _PLACEHOLDER in a]
    b = base.replace("\\", "/").rstrip("/") if base else None
    for r in res.get("results", []):
        if "returned" not in r or r["returned"] in (None, "null", "false"):
            continue
        v, p = str(r["returned"]), (r["args"][ph[0]] if ph else str(r["args"]))
        vv = v.replace("\\", "/")
        if v == "true":
            out.append(p)
        elif kind == "xss":
            if re.search(r"<\s*(script|img|svg|iframe)|['\"]\s*on\w+\s*=|javascript:", v, re.I):
                out.append(p)
        elif _DOTDOT.search(v) or (b and vv != b and not vv.startswith(b + "/")):
            out.append(p)
    return out


def format_results(res: Dict, base: Optional[str] = None, kind: str = "path") -> str:
    if "error" in res:
        return f"## Payload execution failed\n{res['error']}\n{res.get('detail', '')}".rstrip()
    lines = [f"## Payload execution: {res['method']}", f"(class loaded from {res['loaded_from']}; "
             f"call template {res['template']}; project code ran with no file/network/process permissions)", ""]
    for s in res.get("setup", []):
        outcome = "ok" if s.get("ok") else ("THREW " + str(s.get("threw")) if "threw" in s else "ERROR " + str(s.get("error")))
        lines.append(f"setup {s['setup']}: {outcome}")
    ph = [i for i, a in enumerate(res["template"]) if _PLACEHOLDER in a]
    for r in res["results"]:
        arg = r["args"][ph[0]] if ph else r["args"]
        out = ("-> " + json.dumps(r["returned"])) if "returned" in r else ("THREW " + str(r["threw"]))
        lines.append(f"- {json.dumps(arg)} {out}")
    surv = surviving_payloads(res, base=base, kind=kind)
    where = f" or left base {base!r}" if base and kind == "path" else ""
    lines += ["", f"SURVIVING PAYLOADS (returned value still contains a traversal/injection{where}, or a "
                  f"validator returned true): {len(surv)} of {len(res['results'])}"]
    lines += [f"  * {json.dumps(p)}" for p in surv[:20]]
    lines += ["These are measured facts about this step, not estimates: do NOT conclude that this step "
              "removes or blocks the attack when a payload survives it. A surviving payload stops "
              "mattering only if a LATER step that you have also executed neutralizes it.",
              "RULE: if the LAST step you execute in this check still has surviving payloads, this edge is "
              "recorded as consistent (vulnerability not ruled out), whatever you conclude.",
              SURVIVOR_MARKER.format(n=len(surv))]
    return "\n".join(lines)


# Machine-readable survivor count, read by the executor's deterministic survivor rule.
SURVIVOR_MARKER = "[[TG_SURVIVORS={n}]]"
SURVIVOR_RE = re.compile(r"\[\[TG_SURVIVORS=(\d+)\]\]")
