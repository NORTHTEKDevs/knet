# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
# knet on a real Windows, with administrator rights, in the test machine (winvm.py).
#
#   python -I -u test/winvm/run.py [--only clean,service,...] [--keep] [--dist <folder>]
#
# The program is the packaged one. It runs as an ordinary user; where Windows asks for the
# administrator's Yes, the question really appears on the machine's screen and Yes is pressed on
# its keyboard. Judge of "nothing leaves outside the tunnel" is the recording of the machine's
# network card (wire.py). The free servers are the real ones: a few connections, about 60 MB.
import argparse, importlib.util, ipaddress, json, os, re, subprocess, sys, threading, time, traceback, urllib.request

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


def module(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


winvm, wire = module("winvm"), module("wire")
ORDER = "clean,browsers,asked,service,whole,around,filters,cable,kill,takeover,off,restore,signout,restart,back,remove,window,afar"
ap = argparse.ArgumentParser()
ap.add_argument("--only", default=ORDER)
ap.add_argument("--keep", action="store_true", help="leave the machine running at the end")
ap.add_argument("--here", action="store_true", help="go on in the machine that --keep left running")
ap.add_argument("--dist", default=os.path.join(ROOT, "dist", "knet"))
a = ap.parse_args()
FAILED = []
DATA = r"C:\t\data"
PICTURES = os.path.join(HERE, "out")
os.makedirs(PICTURES, exist_ok=True)
BEFORE = os.path.join(winvm.HOME, "before.json")        # for --here; the home address is in it
OWN = ("1.1.1.1", "2606:4700:4700::1111")
LISTS = ("api.black.riseup.net", "black.riseup.net", "riseup.net", "www.vpngate.net")


def check(ok, what, more=""):
    print(("ok   " if ok else "FAIL ") + what + ("" if ok or more == "" else "  [%s]" % str(more)[:600]), flush=True)
    if not ok:
        FAILED.append(what)
    return bool(ok)


def say(*words):
    print("     ", *words, flush=True)


def wait(what, seconds, step=0.5):
    end = time.time() + seconds
    while True:
        r = what()
        if r or time.time() > end:
            return r
        time.sleep(step)


# --- the machine ---------------------------------------------------------------

LIB = r"""
$ProgressPreference = 'SilentlyContinue'
$global:D = 'C:\t\data'
function global:Api($method, $path, $body) {
    $w = [Net.HttpWebRequest]::Create("http://127.0.0.1:$($global:Port)/api/$path")
    $w.Proxy = $null; $w.Method = $method; $w.Timeout = 280000
    if ($global:KeyText) { $w.Headers['X-Knet-Key'] = $global:KeyText }
    if ($body) {
        $b = [Text.Encoding]::UTF8.GetBytes($body); $w.ContentType = 'application/json'; $w.ContentLength = $b.Length
        $s = $w.GetRequestStream(); $s.Write($b, 0, $b.Length); $s.Close()
    }
    try { $r = $w.GetResponse() } catch [Net.WebException] { $r = $_.Exception.Response; if (-not $r) { return '0 ' + $_.Exception.Message } }
    $t = (New-Object IO.StreamReader($r.GetResponseStream(), [Text.Encoding]::UTF8)).ReadToEnd(); $r.Close()
    "$([int]$r.StatusCode) $t"
}
function global:SignIn {
    $u = (Get-Content "$D\url.txt" -Raw).Trim()
    $global:Port = [int]([regex]::Match($u, ':(\d+)/').Groups[1].Value); $global:KeyText = $null
    $a = Api POST hello ('{"code":"' + $u.Substring($u.IndexOf('#c=') + 3) + '"}')
    if (-not $a.StartsWith('200 ')) { return "no: $a" }
    $global:KeyText = ($a.Substring(4) | ConvertFrom-Json).key; 'yes'
}
function global:Seen($more) {
    # what a web site sees of a program that knows nothing of knet
    $t = & curl.exe -s --max-time 25 @more https://www.cloudflare.com/cdn-cgi/trace
    $h = @{}; foreach ($l in $t) { $k, $v = $l.Split('=', 2); $h[$k] = $v }
    "$($h['ip']) $($h['loc'])"
}
function global:Browse {
    # the same question asked by a real browser, which goes where the Windows proxy says. Started with
    # administrator rights, Edge otherwise starts itself again without them and its page is lost.
    $e = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
    # an Edge left from a try before would take the page over and this one would print nothing
    Get-Process msedge -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    $p = Start-Process $e -PassThru -RedirectStandardOutput C:\t\dom.txt -RedirectStandardError C:\t\dom.err -ArgumentList '--headless=new', '--do-not-de-elevate', '--disable-gpu', '--no-first-run', '--user-data-dir=C:\t\edge', '--dump-dom', 'https://www.cloudflare.com/cdn-cgi/trace'
    if (-not $p.WaitForExit(400000)) { taskkill.exe /T /F /PID $p.Id | Out-Null; Start-Sleep 3 }
    $t = Get-Content C:\t\dom.txt -Raw
    "$([regex]::Match($t, '(?m)^ip=(\S+)').Groups[1].Value) $([regex]::Match($t, '(?m)^loc=(\S+)').Groups[1].Value)"
}
function global:Proxy {
    $k = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    "$($k.ProxyEnable)|$($k.ProxyServer)|$($k.ProxyOverride)|$($k.AutoConfigURL)"
}
'lib'
"""


class Guest:
    def __init__(self, m):
        self.m = m
        self.homes = []         # the addresses a site sees without knet

    def sys(self, script, limit=90):
        return self.m.sys.ask(script, limit)

    def owner(self, script, limit=90):
        return self.m.owner.ask(script, limit)

    def api(self, method, path, body=None, limit=120):
        text = self.owner("Api %s '%s' '%s'" % (method, path, "" if body is None else json.dumps(body).replace("'", "''")), limit)
        code, _, rest = text.partition(" ")
        try:
            return int(code), json.loads(rest)
        except ValueError:
            return int(code) if code.isdigit() else 0, rest

    def state(self):
        s, b = self.api("GET", "state")
        return b if s == 200 and isinstance(b, dict) else {}

    def until(self, status, seconds):
        return wait(lambda: (st := self.state()).get("status") == status and st, seconds)

    def processes(self):
        """{word on the command line: process id} of everything knet has running."""
        text = self.sys("Get-CimInstance Win32_Process -Filter \"Name='knet.exe'\" | ForEach-Object { \"$($_.ProcessId)|$($_.CommandLine)\" }")
        out = {}
        for line in text.splitlines():
            pid, _, cmd = line.partition("|")
            if pid.strip().isdigit():
                word = re.search(r'knet\.exe"?(?:\s+([a-z-]+))?', cmd)
                out.setdefault(word and word[1] or "main", int(pid))
        return out

    def seen(self, *more, limit=60):
        r = self.owner("Seen @(%s)" % ",".join("'%s'" % x for x in more), limit).split()
        return (r[0], r[1]) if len(r) == 2 else ("", "")

    def away(self, ip):
        """A site was reached, and it did not see the PC's own address."""
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return False
        return bool(self.homes) and ip not in self.homes

    def there(self, seconds):
        """Waits until Windows is up and the user is signed in, as after a restart."""
        self.m.sys.close()
        self.m.owner.close()

        def answers():
            try:
                return self.sys("'yes'", 20) == "yes" and self.owner("'yes'", 20) == "yes"
            except Exception:
                self.m.sys.close()
                self.m.owner.close()
                return False
        if not wait(answers, seconds, 5):
            return False
        self.owner(LIB)
        self.sys(LIB)
        return True

    def picture(self, name):
        p = os.path.join(PICTURES, name + ".png")
        self.m.screen(p)
        return p


def yes(g, what, limit=150, comes=90):
    """Presses Yes when Windows asks. True when it asked."""
    def asks():
        return g.sys("(Get-Process consent -ErrorAction SilentlyContinue | Measure-Object).Count", 60) not in ("", "0")
    if not check(wait(asks, comes), what + ": Windows asks"):
        g.picture("no-question")
        return False
    end = time.time() + limit
    while asks() and time.time() < end:     # it is drawn late here, and a key that comes too early is lost
        g.picture("question")
        g.m.key("alt", "y")
        time.sleep(4)
    return check(not asks(), what + ": Yes is pressed on the machine's keyboard")


NETWORK = r"""
$o = [ordered]@{}
# the questions that are quick on a machine this slow: Get-NetFirewallRule alone takes minutes
$n = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Sort-Object Name)
$o.adapters = @($n | ForEach-Object { "$($_.Name)|$($_.OperationalStatus)|$($_.GetPhysicalAddress())" })
$o.addresses = @($n | ForEach-Object { $i = $_; $i.GetIPProperties().UnicastAddresses | Where-Object { "$($_.PrefixOrigin)" -ne 'WellKnown' -and "$($_.SuffixOrigin)" -ne 'Random' } | ForEach-Object { "$($i.Name)|$($_.Address)" } } | Sort-Object)
$o.dns = @($n | ForEach-Object { "$($_.Name)|$($_.GetIPProperties().DnsAddresses -join ',')" })
$o.routes = @(Get-NetRoute | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0', '::/0', '0.0.0.0/1', '128.0.0.0/1' -or $_.DestinationPrefix -like '*/32' } | ForEach-Object { "$($_.InterfaceAlias)|$($_.DestinationPrefix)|$($_.NextHop)|$($_.RouteMetric)" } | Sort-Object)
$o.nrpt = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig' -ErrorAction SilentlyContinue | ForEach-Object { "$($_.GetValue('Name'))" })
$r = Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
$o.rules = @($r.GetValueNames() | ForEach-Object { $r.GetValue($_) } | Where-Object { $_ -match '\|Name=knet' } | Sort-Object)
$o.service = "$((Get-Service knet -ErrorAction SilentlyContinue).Status)"
$f = "$env:TEMP\wfp.xml"; netsh wfp show filters file=$f | Out-Null
$o.filters = ([regex]::Matches((Get-Content $f -Raw), '<name>knet [^<]*</name>')).Count; Remove-Item $f
$o.part = @(Get-ChildItem 'C:\Program Files\knet' -ErrorAction SilentlyContinue | ForEach-Object Name)
$o | ConvertTo-Json -Compress
"""


def network(g):
    return json.loads(g.sys(NETWORK, 300))


def gateways(g):
    """Where the free servers are: their addresses, from the list knet saved."""
    text = g.sys("Get-Content '%s\\free.json' -Raw -ErrorAction SilentlyContinue" % DATA, 60)
    return set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text))


def outside(g, since):
    """What left the machine since then, except to a VPN server and for knet's own lists."""
    far = gateways(g)
    lists = set()
    for p in wire.packets(winvm.WIRE, 0):         # answers to questions for the names of the lists
        if not p.out and p.proto == "udp" and p.sport == 53:
            q = wire.name_asked(p._replace(dport=53))
            if q and q.lower() in LISTS:
                d = p.data
                lists |= {".".join(str(b) for b in d[i + 10:i + 14]) for i in range(12, len(d) - 13) if d[i + 2:i + 6] == b"\0\1\0\1" and d[i + 8:i + 10] == b"\0\4"}
    found = wire.left(winvm.WIRE, since)
    # knet itself asks one server for the PC's normal address, from home and on purpose
    own = {k for k in found if k[1] in OWN and k[2] == 443}
    asked, others, silent = wire.opened(winvm.WIRE, since, OWN)
    if own:
        # twice, over IPv4 and IPv6, whenever the network has changed
        say("knet asked %d times for the normal address, somebody else %d times" % (asked, others))
        if others == 0 and silent <= 2 and asked <= 12:
            found = {k: v for k, v in found.items() if k not in own}
    return {k: v for k, v in found.items() if k[1] not in far and k[1] not in lists and not (k[2] == 53 and v[2].lower() in LISTS)}


def quiet_wire(g, since, what, near=False):
    """near: "Home network: Direct", as knet comes. Windows tells its neighbours its name whenever an
    adapter comes or goes, at addresses that no router passes on."""
    got = {k: v for k, v in outside(g, since).items() if not (near and wire.neighbours(k[1]))}
    if not check(not got, what + ": nothing left the machine outside the tunnel", "%d kinds" % len(got)):
        wire.show(got)
    return not got


def start(g, fresh=True, how="C:\\t\\knet\\knet.exe"):
    """The program as the user starts it, but with its data in a folder of the test and no window."""
    g.owner("Get-Item '%s\\url.txt' -ErrorAction SilentlyContinue | Remove-Item -Force" % DATA)
    if fresh:
        g.owner("Remove-Item '%s' -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force '%s' | Out-Null" % (DATA, DATA))
    g.owner("$env:KNET_TEST='%s'; $env:KNET_LIVE='1'; $env:KNET_TEST_KEY='vm'; $env:KNET_PATIENCE='8'; Start-Process '%s' -WindowStyle Hidden" % (DATA, how))
    if not wait(lambda: g.owner("Test-Path '%s\\url.txt'" % DATA) == "True", 60):
        return False
    if not wait(lambda: g.owner("SignIn") == "yes", 30):
        return False
    # the yes to Riseup's servers, which a first start asks for in the window
    return not fresh or g.api("PUT", "settings", {"riseup": True})[0] == 200


def on(g, what, limit=400, **body):
    t = time.time()
    s, b = g.api("POST", "connect", body)
    st = g.until("on", limit)
    if check(s == 200 and st, what + ": on", b if s != 200 else g.state().get("why")):
        say("after %.1f s: %s" % (time.time() - t, (st.get("server") or {}).get("name")))
    return st


def as_before(g, *parts):
    now = network(g)
    for part in parts:
        check(now[part] == g.before[part], "as before: " + part, "%s, before %s" % (now[part], g.before[part]))
    check(g.seen()[0] in g.homes, "the normal connection works again")
    return now


WHOLE = ("adapters", "addresses", "routes", "dns", "nrpt", "filters")


def end_hard(g, holder, seconds):
    """Ends the program itself hard. holder: the process that must go on blocking, and for
    longer than the 20 seconds Windows gives a service that says it has stopped."""
    was = g.processes()
    if not check(was.get("main") and was.get(holder), "the program and its " + holder + " run", was):
        return 0
    g.sys("Stop-Process -Id %d -Force" % was["main"])
    r = g.sys("$t = Get-Date; while (((Get-Date) - $t).TotalSeconds -lt %d) { if (-not (Get-Process -Id %d -ErrorAction SilentlyContinue)) { break }; Start-Sleep -Milliseconds 500 }; [int]((Get-Date) - $t).TotalSeconds" % (seconds, was[holder]), seconds + 90)
    check(r.isdigit() and int(r) >= seconds, "%d seconds after the end of the program the %s still runs" % (seconds, holder), "gone after %s s" % r)
    ip, _ = g.seen(limit=60)
    check(ip == "", "without the program nothing gets out, and nothing goes the normal way", "a site was reached")
    return was[holder]


def blocked(g):
    st = g.state()
    return check(st.get("status") == "blocked" and st["protection"]["leftover"], "opened again it says that the internet is blocked", st.get("status"))


# --- the stages ----------------------------------------------------------------

def stage_clean(g):
    g.before = network(g)
    say("adapters:", *g.before["adapters"])
    check(g.before["service"] == "" and g.before["filters"] == 0 and not g.before["part"], "a Windows that never saw knet", g.before)
    rights = g.owner("(New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)")
    check(rights == "False", "the user's programs run without administrator rights", rights)
    g.homes = sorted({g.seen("-4")[0], g.seen("-6")[0]} - {""})
    check(g.homes, "it has the internet")
    with open(BEFORE, "w") as f:
        json.dump({"before": g.before, "homes": g.homes}, f)
    check(start(g), "knet starts on it", g.owner("Get-ChildItem %s | ForEach-Object Name" % DATA))
    st = g.state()
    check(st.get("status") == "off" and (st.get("server") or {}).get("kind") == "free", "off, with the free servers chosen", st)


def stage_browsers(g):
    st = on(g, "browsers", mode="browsers")
    if not st:
        return
    port = g.api("GET", "settings")[1]["proxy_port"]
    ip, land = g.seen("-x", "http://127.0.0.1:%d" % port)
    check(g.away(ip) and land == st["server"]["country"], "through knet a site sees %s and not us" % land, land)
    check(g.seen()[0] in g.homes, "a program that knet does not carry still goes the normal way")
    check(network(g)["routes"] == g.before["routes"], "no route of Windows changed")
    g.api("POST", "disconnect")
    check(g.until("off", 20), "off")


def afar(g, port):
    """People signed in from afar, over SSH: their programs run outside any sign-in at the screen, where
    Windows' services run. knet's proxy turns them away: they are no services, and Windows does not show
    an ordinary program whose they are."""
    ask = 'curl.exe -s --max-time 40 -o NUL -w "%%{http_connect} %%{http_code}" -x http://127.0.0.1:%d https://www.cloudflare.com/cdn-cgi/trace' % port
    where = 'powershell -NoProfile -Command "(Get-Process -Id $PID).SessionId; [Environment]::UserName"'
    texts = lambda: [e.get("text", "") for e in (g.api("GET", "events?after=0")[1] or []) if isinstance(e, dict)]
    check(not any("SSH" in x for x in texts()), "nobody was turned away so far", texts()[-3:])

    # somebody else: an account of their own, made for this and taken away again
    # 14 letters: for a longer one "net user" stops and asks
    word = "Kn3t-" + os.urandom(4).hex() + "!"
    made = " ".join(g.sys("net.exe user afar '%s' /add 2>&1 | Out-String; net.exe localgroup 'OpenSSH Users' afar /add 2>&1 | Out-Null; "
                          "[bool](net.exe user afar 2>$null | Select-String 'Account active\\s+Yes')" % word, 120).split())
    pass_file = os.path.join(PICTURES, "afar-word.cmd")
    with open(pass_file, "w") as f:
        f.write("@echo %s\n" % word)
    try:
        def other(command, limit=300):
            env = dict(os.environ, SSH_ASKPASS=pass_file, SSH_ASKPASS_REQUIRE="force", DISPLAY="none")
            args = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=" + os.path.join(winvm.HOME, "known"), "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=20",
                    "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1", "-p", str(g.m.state["ssh"]), "afar@127.0.0.1", command]
            return subprocess.run(args, capture_output=True, text=True, timeout=limit, env=env, stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
        r = other(where)
        if check(made.endswith("True") and r.stdout.split() == ["0", "afar"], "somebody else signs in over SSH: their program runs outside any sign-in at the screen, under their own account",
                 (made + " " + r.stdout + r.stderr).strip()[-300:]):
            r = other(ask)
            check(r.stdout.split()[:1] == ["403"], "it asks knet's proxy: turned away", (r.stdout + r.stderr).strip()[-300:])
            said = [x for x in texts() if "SSH" in x]
            check(len(said) == 1 and "turned away" in said[0] and said[0].endswith("."), "What happened says so", said or texts()[-3:])
            r = other(ask.replace("-x http://127.0.0.1:%d" % port, "--socks5-hostname 127.0.0.1:%d" % port).replace("%{http_connect} %{http_code}", "%{exitcode}"))
            check(r.stdout.split()[:1] == ["97"], "and by the other way in (SOCKS) just the same", (r.stdout + r.stderr).strip()[-300:])
    finally:
        os.remove(pass_file)
        g.sys("net.exe user afar /delete 2>&1 | Out-Null; 'ok'", 120)
    # The owner of knet, signed in the same way. Their account has administrator rights, and Windows does
    # not show a program without them whose such a program is: turned away as well.
    r = g.m.ssh(where, 180)
    check(r.stdout.split() == ["0", "owner"], "the owner of knet signs in over SSH: outside any sign-in at the screen too", (r.stdout + r.stderr).strip())
    r = g.m.ssh(ask, 180)
    check(r.stdout.split()[:1] == ["403"], "and is turned away like anybody from afar", (r.stdout + r.stderr).strip())
    check(len([x for x in texts() if "SSH" in x]) == 1, "What happened has said it once, however many came")
    check(g.seen("-x", "http://127.0.0.1:%d" % port)[0] not in [""] + g.homes, "while the owner at the screen is carried as before")
    # A service of Windows runs outside any sign-in at the screen as well, and is carried as before: the
    # background transfer service, which the owner asks to fetch a file through knet and nothing else.
    got = " ".join(g.owner("Remove-Item C:\\t\\bits.txt -ErrorAction SilentlyContinue; try { Start-BitsTransfer -Source http://www.msftconnecttest.com/connecttest.txt -Destination C:\\t\\bits.txt "
                           "-ProxyUsage Override -ProxyList 'http://127.0.0.1:%d' -ErrorAction Stop; Get-Content C:\\t\\bits.txt -Raw } catch { 'failed: ' + $_.Exception.Message }" % port, 300).split())
    svc = g.sys("(Get-CimInstance Win32_Service -Filter \"Name='BITS'\").ProcessId", 120)
    check(got == "Microsoft Connect Test", "a service of Windows, asked by the owner to fetch through knet: carried", "%s (the service runs in process %s)" % (got[:200], svc or "none"))
    check(len([x for x in texts() if "SSH" in x]) == 1, "and nothing more was said")


def stage_afar(g):
    """The last stage: a new account signs in for the first time in it, and Windows is busy with that for
    minutes afterwards. (Run before the stages that time the helper, it made an older helper too slow to
    stop within the ten seconds a new one waits for it.)"""
    if not g.state() and not check(start(g), "knet starts once more"):
        return
    st = on(g, "browsers, for those from afar", mode="browsers")
    if not st:
        return
    afar(g, g.api("GET", "settings")[1]["proxy_port"])
    g.api("POST", "disconnect")
    check(g.until("off", 20), "off")


def stage_asked(g):
    """Whole computer without "approve once": Windows asks each time it is switched on."""
    g.api("PUT", "settings", {"try_first": False})
    done = {}
    t = threading.Thread(target=lambda: done.update(st=on(g, "whole computer, asked", mode="everything", server="free", country="")))
    t.start()
    yes(g, "whole computer")
    t.join()
    if done.get("st"):
        ip, land = g.seen()
        check(g.away(ip) and land == done["st"]["server"]["country"], "every program is away", land)
        at = wire.mark(winvm.WIRE)
        old = end_hard(g, "helper", 45)
        quiet_wire(g, at, "program ended hard", near=True)
        if check(start(g, fresh=False), "it starts again") and blocked(g):
            done.clear()
            t = threading.Thread(target=lambda: done.update(st=on(g, "whole computer again")))
            t.start()
            yes(g, "whole computer again")
            t.join()
            check(g.away(g.seen()[0]), "every program is away again")
            check(old not in g.processes().values(), "the helper of before has gone", g.processes())
            quiet_wire(g, at, "until it was back", near=True)
    g.api("POST", "disconnect")
    check(g.until("off", 60), "off", g.state())
    now = network(g)
    for part in ("adapters", "addresses", "routes", "dns", "nrpt", "filters", "service"):
        check(now[part] == g.before[part], "nothing stays behind: " + part, "%s, before %s" % (now[part], g.before[part]))
    say("in Program Files:", *now["part"])
    say("in the firewall:", *now["rules"])
    check(g.seen()[0] in g.homes, "the normal connection works again")


def stage_service(g):
    done = {}
    t = threading.Thread(target=lambda: done.update(r=g.api("POST", "service/install", {}, 300)))
    t.start()
    yes(g, "approve once")
    t.join()
    check(done["r"][0] == 200 and done["r"][1].get("service") == "ready", "the service is installed", done["r"])
    qc = g.sys("sc.exe qc knet")
    check("DEMAND_START" in qc and "LocalSystem" in qc and r"\Program Files\knet\knet.exe" in qc, "started only when knet asks, from Program Files", qc)
    acl = g.sys(r"icacls 'C:\Program Files\knet\knet.exe'")
    check(not re.search(r"(?i)(users|everyone|authenticated users|owner).*\((F|M|W|.*WD.*)\)", acl), "the user's programs cannot change that file", acl)
    text = g.owner(r"try { [IO.File]::OpenWrite('C:\Program Files\knet\knet.exe').Close(); 'could' } catch { 'refused' }")
    check(text == "refused", "Windows refuses the user to write there", text)
    check("RUNNING" not in g.sys("sc.exe query knet"), "it does not run while nothing needs it")


def stage_whole(g):
    g.api("PUT", "settings", {"try_first": False, "kill_switch": True, "lan": "block", "keep_running": True})
    st = on(g, "whole computer", mode="everything", server="free", country="")
    if not st:
        g.picture("whole-failed")
        return
    asked = g.sys("(Get-Process consent -ErrorAction SilentlyContinue | Measure-Object).Count")
    check(asked == "0", "without a question, thanks to the service", asked)
    check(st["protection"]["holding"] and st["protection"]["helper"] == "on", "the block is in place", st["protection"])
    time.sleep(3)
    at = wire.mark(winvm.WIRE)
    ip, land = g.seen()
    check(g.away(ip), "a program that knows nothing of knet is somewhere else for a site")
    check(land == st["server"]["country"], "in the country knet names", "%s, knet says %s" % (land, st["server"]["country"]))
    name = "k%d.example.com" % time.time()
    g.sys("Clear-DnsClientCache; Resolve-DnsName %s -ErrorAction SilentlyContinue | Out-Null; Resolve-DnsName www.debian.org -Type A | Out-Null" % name)
    got = g.sys("(Resolve-DnsName www.debian.org -Type A | Where-Object IPAddress | Measure-Object).Count")
    check(got.isdigit() and int(got) > 0, "Windows' own name service gets answers", got)
    asked = [p for p in wire.packets(winvm.WIRE, at) if p.out and p.dport == 53 and p.proto == "udp"]
    check(not asked, "and not one question for a name was on the wire", [wire.name_asked(p) for p in asked][:5])
    six = g.sys("Clear-DnsClientCache; (Resolve-DnsName www.google.com -Type AAAA -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -match ':' } | Measure-Object).Count")
    check(six == "0", "no IPv6 addresses are handed out while the server has no IPv6", six)
    size = g.sys("$p = \"$env:TEMP\\f.bin\"; curl.exe -s --max-time 100 -o $p 'https://h3.speed.cloudflare.com/__down?bytes=10000000'; (Get-Item $p).Length; Remove-Item $p", 130)
    check(size == "10000000", "a download of 10 MB arrives whole", size)
    ntp = g.sys(r"$u = New-Object Net.Sockets.UdpClient; $u.Client.ReceiveTimeout = 5000; $b = New-Object byte[] 48; $b[0] = 0x23; $n = 0; foreach ($i in 1..4) { try { $u.Send($b, 48, 'time.cloudflare.com', 123) | Out-Null; $e = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0); $n = $u.Receive([ref]$e).Length; break } catch {} }; $n")
    check(ntp == "48", "UDP works too (a time server answers)", ntp)
    time.sleep(8)
    quiet_wire(g, at, "whole computer")
    g.whole = True


def stage_around(g):
    """Ways a program could try to go past the block."""
    at = wire.mark(winvm.WIRE)
    mine = g.sys("(Get-NetIPAddress -InterfaceAlias Ethernet* -AddressFamily IPv4 | Select-Object -First 1).IPAddress")
    ip, _ = g.seen("--interface", mine)
    check(ip not in g.homes, "a program that binds itself to the network card gets nowhere", "it reached a site from home")
    r = g.sys("Resolve-DnsName k%d.example.org -Server 10.0.2.3 -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue | Measure-Object | ForEach-Object Count" % time.time())
    say("a question straight to the router's name server:", r, "answers")
    g.sys("ping.exe -n 2 -w 1500 -S %s 1.1.1.1 | Out-Null; ping.exe -n 2 -w 1500 10.0.2.2 | Out-Null; ping.exe -6 -n 1 -w 1500 2606:4700:4700::1111 | Out-Null" % mine)
    g.sys("$u = New-Object Net.Sockets.UdpClient(0); foreach ($h in '10.0.2.2', '239.255.255.250', '8.8.8.8') { try { $u.Send([byte[]](1..20), 20, $h, 4444) | Out-Null } catch {} }")
    time.sleep(4)
    quiet_wire(g, at, "direct tries")


def stage_filters(g):
    """The filters are made anew while the tunnel runs over UDP: Windows looks at open connections again."""
    at = wire.mark(winvm.WIRE)
    for lan in ("direct", "block", "direct", "block"):
        s, b = g.api("PUT", "settings", {"lan": lan})
        check(s == 200, "home network: " + lan, b)
        time.sleep(3)
        ip, land = g.seen()
        check(g.away(ip), "still away after the change", land)
    check(g.state().get("status") == "on", "still on", g.state().get("why"))
    far = gateways(g)
    ports = {(p.proto, p.dport) for p in wire.packets(winvm.WIRE, at) if p.out and str(p.dst) in far}
    say("the tunnel uses", *sorted("%s %d" % x for x in ports))


def stage_cable(g):
    at = wire.mark(winvm.WIRE)
    g.m.link(False)
    time.sleep(12)
    st = g.state()
    check(st.get("status") != "on", "cable out: it does not say on", st.get("status"))
    g.m.link(True)
    t = time.time()
    back = wait(lambda: g.state().get("status") == "on" and g.away(g.seen()[0]), 90, 1)
    check(back, "cable in again: it comes back by itself", g.state().get("why"))
    say("back after %.0f s" % (time.time() - t))
    # another address on the same network, as after a move to another room's router
    alias = g.sys("([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { $_.Name -like 'Ethernet*' } | Select-Object -First 1).Name")
    g.sys("Set-NetIPInterface -InterfaceAlias '%s' -Dhcp Disabled; Get-NetIPAddress -InterfaceAlias '%s' -AddressFamily IPv4 | Remove-NetIPAddress -Confirm:$false; Get-NetRoute -InterfaceAlias '%s' -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false; New-NetIPAddress -InterfaceAlias '%s' -IPAddress 10.0.2.77 -PrefixLength 24 -DefaultGateway 10.0.2.2 | Out-Null" % ((alias,) * 4), 120)
    t = time.time()
    back = wait(lambda: g.state().get("status") == "on" and g.away(g.seen()[0]), 90, 1)
    check(back, "another address of the PC: it comes back by itself", g.state().get("why"))
    say("back after %.0f s" % (time.time() - t))
    g.sys("Remove-NetIPAddress -InterfaceAlias '%s' -IPAddress 10.0.2.77 -Confirm:$false; Remove-NetRoute -InterfaceAlias '%s' -DestinationPrefix 0.0.0.0/0 -Confirm:$false -ErrorAction SilentlyContinue; Set-NetIPInterface -InterfaceAlias '%s' -Dhcp Enabled; ipconfig /renew | Out-Null" % ((alias,) * 3), 120)
    back = wait(lambda: g.state().get("status") == "on" and g.away(g.seen()[0]), 90, 1)
    check(back, "and back on the first address", g.state().get("why"))
    quiet_wire(g, at, "network changes")


def stage_kill(g):
    """Each of knet's processes is ended hard while a program keeps asking for the internet."""
    g.sys("Start-Process powershell -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command', 'while ($true) { curl.exe -s --max-time 4 -o NUL https://www.example.com/; Clear-DnsClientCache; Start-Sleep -Milliseconds 300 }'")
    for word in ("tunnel", "server", "pump"):
        pid = g.processes().get(word)
        if not check(pid, "there is a process " + word, g.processes()):
            continue
        at = wire.mark(winvm.WIRE)
        g.sys("Stop-Process -Id %d -Force" % pid)
        t = time.time()
        time.sleep(2)
        back = wait(lambda: g.state().get("status") == "on" and g.away(g.seen()[0]), 90, 1)
        check(back, word + " ended hard: it comes back by itself", g.state().get("why"))
        say("back after %.0f s" % (time.time() - t))
        quiet_wire(g, at, word + " ended hard")


def stage_takeover(g):
    """The program itself is ended hard. The service must go on blocking until it is back."""
    at = wire.mark(winvm.WIRE)
    service = end_hard(g, "service", 75)
    g.picture("takeover")
    quiet_wire(g, at, "program ended hard")
    check(start(g, fresh=False), "it starts again")
    blocked(g)
    time.sleep(8)
    quiet_wire(g, at, "opened again")
    st = on(g, "turned on again")
    check(st and g.away(g.seen()[0]), "sites see the tunnel again")
    check(g.processes().get("service") == service, "by the same process, without a question", g.processes())
    quiet_wire(g, at, "until it was back")


def stage_off(g):
    g.sys("Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | Where-Object { $_.CommandLine -like '*example.com*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }")
    g.api("POST", "disconnect")
    check(g.until("off", 30), "off", g.state())
    wait(lambda: network(g)["filters"] == 0, 20, 2)
    as_before(g, "adapters", "addresses", "routes", "dns", "nrpt", "filters")


def stage_restore(g):
    """After a hard end back to the normal connection: through Windows' message, then through knet."""
    for way in ("message", "knet"):
        if not on(g, "before the end", mode="everything", server="free"):
            return
        service = end_hard(g, "service", 5)
        if way == "message":
            g.picture("stopped")

            def gone():
                # it does not take the keyboard from whoever is typing, so it wants the mouse;
                # it stands in the middle of the screen, Yes at this place of the picture
                g.m.click(357, 240, 640, 400)
                time.sleep(4)
                return service not in g.processes().values()
            check(wait(gone, 120), "a click on Yes in the message ends the block")
            check(start(g, fresh=False), "it starts again")
            check(wait(lambda: g.state().get("status") == "off", 20), "and is off", g.state())
        else:
            check(start(g, fresh=False), "it starts again")
            blocked(g)
            s, b = g.api("POST", "restore", {})
            check(s == 200 and g.until("off", 120), "restored through knet", b)
        as_before(g, "adapters", "addresses", "routes", "dns", "nrpt", "filters")


def stage_signout(g):
    """The user signs out of Windows: while knet is on, and while the service still blocks for a
    knet that was ended. With fast startup a shutdown is only that, so nothing may stay."""
    g.sys(r"Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' ForceAutoLogon 1 -Type DWord")
    for way in ("on", "ended hard"):
        if not on(g, "before signing out", mode="everything", server="free"):
            return
        service = end_hard(g, "service", 5) if way == "ended hard" else g.processes().get("service")
        check(service, "the service holds it", g.processes())
        g.sys("logoff.exe (Get-Process explorer | Select-Object -First 1).SessionId")
        t = time.time()
        if check(wait(lambda: service not in g.processes().values(), 240, 2), "signed out while knet was %s: the service has ended" % way, g.processes()):
            say("after %.0f s" % (time.time() - t))
        now = network(g)
        for part in WHOLE:
            check(now[part] == g.before[part], "as before: " + part, "%s, before %s" % (now[part], g.before[part]))
        if not check(g.there(1800), "signed in again"):
            return
        check(g.seen()[0] in g.homes, "the normal connection works")
        check(start(g, fresh=False), "knet starts")
        check(wait(lambda: g.state().get("status") == "off" and not g.state()["protection"]["leftover"], 20), "and is off", g.state())


def stage_restart(g):
    """Windows restarts while everything is on, and knet is set to start with it."""
    g.api("PUT", "settings", {"start_with_windows": False})
    if not on(g, "before the restart", mode="everything", server="free"):
        return
    g.m.sys.close()
    try:
        g.m.sys.ask("shutdown /r /t 0 /f", 20)
    except Exception:
        pass
    time.sleep(20)


def stage_back(g):
    if not check(g.there(1800), "Windows is back"):
        return
    now = network(g)
    check(now["filters"] == 0 and now["routes"] == g.before["routes"] and now["adapters"] == g.before["adapters"], "after a restart nothing of knet is left in the network", now)
    check(wait(lambda: g.seen()[0] in g.homes, 120, 3), "and the internet works")
    check(start(g, fresh=False), "knet starts again")
    on(g, "after the restart", mode="everything", server="free")
    check(g.away(g.seen()[0]), "away again, without a question")
    g.api("POST", "disconnect")
    g.until("off", 30)


def stage_remove(g):
    done = {}
    t = threading.Thread(target=lambda: done.update(r=g.api("POST", "service/remove", {}, 300)))
    t.start()
    yes(g, "take the approval back")
    t.join()
    check(done["r"][0] == 200 and done["r"][1].get("service") == "none", "the service is removed", done["r"])
    check("1060" in g.sys("sc.exe query knet"), "Windows does not know it any more")
    g.api("POST", "quit")
    check(wait(lambda: not g.processes(), 30), "after Quit no process is left", g.processes())


WINDOWS = r"""
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$a = [Windows.Automation.AutomationElement]
$kind = New-Object Windows.Automation.PropertyCondition($a::ClassNameProperty, 'knet-window')
@($a::RootElement.FindAll('Children', $kind) | ForEach-Object { $_.Current.NativeWindowHandle }) -join ' '
"""


WINDOWS_API = """
if (-not ('Winvm.W' -as [type])) { Add-Type -Namespace Winvm -Name W -MemberDefinition '
    [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h, int[] r);
    [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr h, int[] p);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, System.Text.StringBuilder s, int n);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindowExW(IntPtr over, IntPtr after, string kind, string title);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern IntPtr GetWindowDpiAwarenessContext(IntPtr h);
    [DllImport("user32.dll")] public static extern int GetAwarenessFromDpiAwarenessContext(IntPtr c);
    [StructLayout(LayoutKind.Sequential)] public struct Icon { public int size; public IntPtr window; public int id; public Guid guid; }
    [DllImport("shell32.dll")] public static extern int Shell_NotifyIconGetRect(ref Icon i, int[] r);' }
"""

# The dialogs that can be seen, each as "2:knet": the program it belongs to, and before it 2 when Windows
# draws it for the display it is on and does not stretch it. Windows and other programs keep dialogs of
# their own that count as seen without being on the screen: what is asked of knet is asked of knet's.
DIALOGS = WINDOWS_API + """
if (-not ('Winvm.P' -as [type])) { Add-Type -Namespace Winvm -Name P -MemberDefinition '[DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint p);' }
$h = [IntPtr]0
while (($h = [Winvm.W]::FindWindowExW([IntPtr]0, $h, '#32770', [NullString]::Value)) -ne [IntPtr]0) {
    if ([Winvm.W]::IsWindowVisible($h)) {
        [uint32]$p = 0
        [void][Winvm.P]::GetWindowThreadProcessId($h, [ref]$p)
        $n = (Get-Process -Id $p -ErrorAction SilentlyContinue).ProcessName
        "" + [Winvm.W]::GetAwarenessFromDpiAwarenessContext([Winvm.W]::GetWindowDpiAwarenessContext($h)) + ":" + $(if ($n) { $n } else { "process-" + $p })
    }
}
"""

# "0" when knet's icon is at the clock. Windows hides a new one behind the arrow there until the user
# wants it to be seen, and says of hidden ones that it does not know them.
SHOWN = r"""
$k = Get-ChildItem 'HKCU:\Control Panel\NotifyIconSettings' | Where-Object { (Get-ItemProperty $_.PSPath).ExecutablePath -like '*\Programs\knet\knet.exe' }
if ($k) { Set-ItemProperty $k.PSPath IsPromoted 1 -Type DWord; 'yes' }
"""
ICON = WINDOWS_API + """
$i = New-Object 'Winvm.W+Icon'
$i.size = [Runtime.InteropServices.Marshal]::SizeOf($i)
$i.window = [Winvm.W]::FindWindowExW([IntPtr]0, [IntPtr]0, [NullString]::Value, 'knet knet')
if ($i.window -eq [IntPtr]0) { $i.window = [Winvm.W]::FindWindowExW([IntPtr](-3), [IntPtr]0, [NullString]::Value, 'knet knet') }
$i.id = 1
[Winvm.W]::Shell_NotifyIconGetRect([ref]$i, (New-Object int[] 4))
"""


# Another program that takes the clipboard for 0.6 s, again and again, until it is enough.
HOLDS = r"""
Add-Type -Namespace Winvm -Name C -MemberDefinition '[DllImport("user32.dll")] public static extern bool OpenClipboard(IntPtr h); [DllImport("user32.dll")] public static extern bool CloseClipboard();'
$end = (Get-Date).AddSeconds(400)
while ((Get-Date) -lt $end -and -not (Test-Path C:\t\enough)) { if ([Winvm.C]::OpenClipboard([IntPtr]0)) { Start-Sleep -Milliseconds 600; [void][Winvm.C]::CloseClipboard() }; Start-Sleep -Milliseconds 200 }
"""
# Something that needs all there is of the processor, until it is enough.
BUSY = r"$t = Get-Date; while (((Get-Date) - $t).TotalSeconds -lt 400 -and -not (Test-Path C:\t\enough)) { 1..20000 | ForEach-Object { } }"


class Twin:
    """knet's window on the machine's screen, next to the same window here (twin.py), which says where
    things are in it and what they must look like."""

    def __init__(self, g):
        self.g = g
        self.p = subprocess.Popen([sys.executable, "-u", os.path.join(HERE, "twin.py")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, creationflags=subprocess.CREATE_NO_WINDOW)
        if self.p.stdout.readline().strip() != "ready":
            raise RuntimeError("the twin window did not start")

    def ask(self, **what):
        self.p.stdin.write(json.dumps(what) + "\n")
        self.p.stdin.flush()
        r = json.loads(self.p.stdout.readline())
        if "bad" in r:
            raise RuntimeError("twin: " + r["bad"])
        return r["ok"]

    def end(self):
        self.p.stdin.close()
        self.p.wait(30)

    def open(self, window, scenario):
        """The twin in that state and as large as the window is now."""
        r = self.g.owner(WINDOWS_API + "$r = New-Object int[] 4; $p = New-Object int[] 2; $h = [IntPtr][long]%s; [void][Winvm.W]::GetClientRect($h, $r); [void][Winvm.W]::ClientToScreen($h, $p); \"$p $($r[2]) $($r[3])\"" % window, 90).split()
        self.left, self.top, wide, high = map(int, r)
        self.ask(open=scenario, wide=wide, high=high)
        return wide, high

    def spot(self, what):
        x, y, w, h = self.ask(box=what)
        return self.left + x + w / 2, self.top + y + h / 2

    def click(self, what, times=1):
        self.g.m.click(*self.spot(what), 1280, 800, times)
        self.ask(click=what)

    def wheel(self, notches):
        x, y = self.spot("#main")
        self.g.m.move(x, y, 1280, 800)
        for _ in range(abs(notches)):
            self.g.m.button("wheel-up" if notches > 0 else "wheel-down")
        self.ask(wheel=[int(x - self.left), int(y - self.top), notches])

    def both(self, what):
        """The twin's picture with where that piece is in it, and the machine's screen."""
        bmp = os.path.join(PICTURES, "twin.bmp")
        box = [round(v) for v in self.ask(box=what)]
        self.ask(picture=bmp.replace("/", "\\"))
        with open(bmp, "rb") as f:
            d = f.read()
        os.remove(bmp)
        self.g.m.move(2, 400, 1280, 800)
        return box, d, self.g.m.pixels()

    def share(self, box, d, screen, lower=0, most=1.0):
        """How much of that piece looks another way so far below its place on the screen: 0 to 1, or `most` when it is more."""
        (x, y, w, h), (sw, sh, on) = box, screen
        start, wide = int.from_bytes(d[10:14], "little"), int.from_bytes(d[18:22], "little")
        bad = 0
        for j in range(h):
            here, there = start + ((y + j) * wide + x) * 4, ((self.top + y + lower + j) * sw + self.left + x) * 3
            for i in range(w):
                q, r = here + i * 4, there + i * 3
                if max(abs(d[q + 2] - on[r]), abs(d[q + 1] - on[r + 1]), abs(d[q] - on[r + 2])) > 60:
                    bad += 1
            if bad > most * w * h:
                return most
        return bad / (w * h)

    def differs(self, what):
        """How much of that piece looks another way on the machine's screen: 0 to 1."""
        return self.share(*self.both(what))

    def look_for(self, what):
        """The middle of that piece on the screen when it may stand higher or lower there, or None."""
        box, d, screen = self.both(what)
        x, y, w, h = box
        found = min((self.share(box, d, screen, n, 0.05), abs(n), n) for n in range(-self.top - y, screen[1] - self.top - y - h))
        return found[0] < 0.05 and (self.left + x + w / 2, self.top + y + found[2] + h / 2)

    def same(self, what, words, seconds=90):
        seen = []

        def now():
            seen.append(round(self.differs(what), 3))
            return seen[-1] < 0.02
        return check(wait(now, seconds, 3), words, "%s differs in %s of its pixels" % (what, seen[-3:]))


def stage_window(g):
    """Installed and used like the user does it, without anything of the test: the installer, the
    window with the machine's own mouse and keyboard, a browser, and off the computer again."""
    if not g.homes:
        # this step by itself: what a site sees of the machine without knet, and Windows before knet
        g.homes = sorted({g.seen("-4")[0], g.seen("-6")[0]} - {""})
        g.before = network(g)
    setup = r"& 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -NoProfile -ExecutionPolicy Bypass -File C:\t\knet\setup.ps1 install quiet | Out-String"
    start = r"Remove-Item Env:KNET_TEST, Env:KNET_LIVE, Env:KNET_TEST_KEY -ErrorAction SilentlyContinue; Start-Process $env:LOCALAPPDATA\Programs\knet\knet.exe"

    def windows():
        return g.owner(WINDOWS, 150).split()

    def kept(name):
        """A value of the settings knet saved."""
        try:
            return json.loads(g.owner(r"Get-Content $env:LOCALAPPDATA\knet\config.json -Raw"))["settings"].get(name)
        except (ValueError, KeyError):
            return None

    def status():
        try:
            return json.loads(g.owner(r"Get-Content $env:LOCALAPPDATA\knet\status.json -Raw")).get("status")
        except ValueError:
            return None

    def clip():
        return g.owner("Get-Clipboard -Raw")

    def browse():
        """The address and the country a site in Edge sees. On a computer this slow a part of Edge gives
        up now and then, with knet and without, and then there is no page: five tries."""
        for _ in range(5):
            t = time.time()
            r = g.owner("Browse", 480).split()
            say("Edge took %.0f s" % (time.time() - t))
            if len(r) == 2:
                return r
        return ["", ""]

    def words(what):
        """The headings of two pages to the clipboard, by two clicks and Ctrl+C, three times each. This
        computer is only played by another one: when it has much to do its window can be ten seconds behind."""
        got = []
        for name, title in (("tools", "Tools"), ("settings", "Settings")) * 3:
            twin.click('[data-k="nav:%s"]' % name)
            twin.click("h1", 2)
            g.m.key("ctrl", "c")
            got.append(bool(wait(lambda: clip() == title, 45, 1)))
        check(all(got), what, got)

    def run_hidden(name, script, times=1):
        g.owner("Remove-Item C:\\t\\enough -ErrorAction SilentlyContinue; Set-Content C:\\t\\%s.ps1 -Value @'\n%s\n'@" % (name, script))
        g.owner("1..%d | ForEach-Object { Start-Process powershell.exe -WindowStyle Hidden -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'C:\\t\\%s.ps1' }" % (times, name))
        time.sleep(10)

    def enough():
        g.owner("Set-Content C:\\t\\enough 1")
        time.sleep(8)
    twin = Twin(g)
    g.owner(setup, 240)
    there = g.owner(r"Test-Path $env:LOCALAPPDATA\Programs\knet\knet.exe")
    check(there == "True", "the installer puts it in its place", there)
    t = time.time()
    g.owner(start)
    first = wait(windows, 180, 2)
    if not check(len(first) == 1, "its window opens", first):
        return
    say("after %.0f s" % (time.time() - t))
    say("inside: %d x %d" % twin.open(first[0], "first"))
    twin.same(".nav", "it is drawn as it is here")
    twin.same(".big", "the switch says off")
    say("picture:", g.picture("window-off"))
    # an update while the window is open
    g.owner(setup, 240)
    check(wait(lambda: not windows(), 90, 3), "the installer replaces a running knet: its window goes too", windows())
    g.owner(start)
    second = wait(windows, 180, 2)
    check(len(second) == 1 and second != first, "started again: one new window", (first, second))
    g.owner(start)
    time.sleep(20)
    check(windows() == second, "started once more: the same window and no other", (second, windows()))
    # Closed and opened again at once
    for i in range(3):
        old = windows()
        g.owner(WINDOWS_API + "foreach ($h in '%s'.Split(' ')) { [void][Winvm.W]::PostMessageW([IntPtr][long]$h, 16, [IntPtr]0, [IntPtr]0) }\nStart-Sleep -Milliseconds %d\n" % (" ".join(old), i * 700) + start)
        new = wait(lambda: [w for w in windows() if w not in old] and windows(), 120, 2)
        check(new and len(new) == 1, "closed and opened again after %.1f s: one window" % (i * 0.7), (old, windows()))
    window = windows()[0]
    twin.open(window, "first")
    twin.same(".big", "and it works")

    # the settings: a switch, the wheel, a number typed over the old one, words to the clipboard
    twin.click('[data-k="nav:settings"]')
    twin.same("h1", "a click on Settings opens them")
    words("a word by two clicks and Ctrl+C is in Windows' clipboard, six times")
    run_hidden("busy", BUSY, 6)
    words("also when the computer is busy")
    enough()
    run_hidden("holds", HOLDS)
    words("also when another program takes the clipboard again and again")
    enough()
    run = r"[bool](Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -ErrorAction SilentlyContinue).knet"
    for want in ("True", "False"):
        twin.click('.sw[data-arg="start_with_windows"]')
        check(wait(lambda: g.owner(run) == want, 60, 2), "the switch for starting with Windows: " + ("on" if want == "True" else "off"), g.owner(run))
    port = '[data-k="set"][data-arg="proxy_port"]'
    twin.wheel(-12)
    twin.same(port, "the wheel moves the page as far as here")
    for number in ("1091", "1080"):
        twin.click(port)
        g.m.key("ctrl", "a")
        g.m.type(number)
        g.m.key("ret")
        for k in ("Control+a", number, "Enter"):
            twin.ask(**{"type" if k == number else "press": k})
        check(wait(lambda: kept("proxy_port") == int(number), 60, 2), "a port typed on the keyboard is saved: " + number, kept("proxy_port"))

    # a file of another VPN service through Windows' own dialog
    g.owner("Set-Content C:\\t\\oslo.conf -Encoding ascii \"[Interface]`nPrivateKey = $([Convert]::ToBase64String([byte[]](1..32)))`nAddress = 10.9.0.2/32`n`n[Peer]`nPublicKey = $([Convert]::ToBase64String([byte[]](33..64)))`nAllowedIPs = 0.0.0.0/0`nEndpoint = 203.0.113.9:51820\"")
    twin.click('[data-k="nav:servers"]')
    twin.same("h1", "the page Servers")
    # the free countries are others here than there, so what follows them stands higher or lower
    place = twin.look_for('[data-k="pickfiles"]')
    if check(place, "its button Choose files is there"):
        g.m.click(*place, 1280, 800, 2)     # twice, as many do everywhere

    def front():
        return g.owner(WINDOWS_API + "$s = New-Object Text.StringBuilder 200; [void][Winvm.W]::GetClassNameW([Winvm.W]::GetForegroundWindow(), $s, 200); \"$s\"")

    def dialogs():
        """Knet's own dialogs and those of other programs, each as "awareness:program"."""
        seen = g.owner(DIALOGS).split()
        return [x for x in seen if x.lower().endswith(":knet")], [x for x in seen if not x.lower().endswith(":knet")]
    if check(wait(lambda: front() == "#32770" and g.owner(DIALOGS), 300, 3), "Windows' dialog for files is open", front()):
        time.sleep(15)
        mine, others = dialogs()
        check(mine == ["2:knet"], "a double click opens one, and it is not stretched", " ".join(mine + others))
        if others:
            say("a dialog of another program counts as seen too:", " ".join(others))
        say("picture:", g.picture("window-files"))
        g.m.type("C:\\t\\oslo.conf")
        g.m.key("ret")
        ways = r"@(Get-ChildItem $env:LOCALAPPDATA\knet\ways -File -ErrorAction SilentlyContinue).Count"
        check(wait(lambda: g.owner(ways) == "1", 90, 2), "the file chosen in it is taken in", g.owner(ways))
        time.sleep(8)
        mine, others = dialogs()
        if not check(mine == [], "and no second dialog comes after it", " ".join(mine + others)):
            g.m.key("esc")
    say("picture:", g.picture("window-servers"))

    # filling the screen, and back
    twin.click('[data-k="nav:tools"]')
    twin.same("h1", "the page Tools")
    small = twin.open(window, "first")
    for keys, words in ((("meta_l", "up"), "larger"), (("meta_l", "down"), "as before")):
        g.m.key(*keys)
        time.sleep(8)
        now = twin.open(window, "first")
        twin.ask(click='[data-k="nav:tools"]')
        check((now != small) == (words == "larger"), "with the keys of Windows the window is " + words, (small, now))
        twin.same(".nav", "and drawn for that size")

    # opened while the display is off: right when it comes back
    old = windows()
    g.owner(WINDOWS_API + "[void][Winvm.W]::PostMessageW([IntPtr]0xffff, 0x112, [IntPtr]0xf170, [IntPtr]2)")
    time.sleep(5)
    g.owner(WINDOWS_API + "[void][Winvm.W]::PostMessageW([IntPtr][long]%s, 16, [IntPtr]0, [IntPtr]0)" % old[0])
    wait(lambda: not windows(), 60, 2)
    g.owner(start)
    wait(windows, 120, 2)
    time.sleep(8)
    say("picture:", g.picture("window-display-off"))
    for x in (640, 700):
        g.m.move(x, 400, 1280, 800)
    window = windows()[0]
    twin.open(window, "first")
    for what in (".nav", ".big"):
        twin.same(what, "opened while the display was off, and drawn when it came back: " + what)

    # Windows' own shell begins anew: the icon at the clock comes back
    check(wait(lambda: g.owner(SHOWN) == "yes", 60, 3), "Windows knows knet's icon")
    check(wait(lambda: g.owner(ICON) == "0", 60, 3), "and shows it at the clock", g.owner(ICON))
    g.owner("Get-Process explorer | Stop-Process -Force")
    check(wait(lambda: g.owner(ICON) != "0", 30, 1), "Explorer ends, and the icon with it")
    if not wait(lambda: g.owner("@(Get-Process explorer -ErrorAction SilentlyContinue).Count") not in ("", "0"), 30, 2):
        g.owner("Start-Process explorer.exe")
    check(wait(lambda: g.owner(ICON) == "0", 420, 3), "and is there again when Explorer is", g.owner(ICON))
    check(windows() == [window], "the window has stayed", windows())

    # what it is for. The first click on the switch asks who runs the free servers, and the yes
    # is a click like any other.
    proxy = g.owner("Proxy")
    twin.click('[data-k="nav:home"]')
    twin.open(window, "first")
    twin.click(".big")
    twin.same(".ask2 h2", "the first click on the switch asks about Riseup's servers")
    check(status() != "on" and kept("riseup") is not True, "and nothing of Riseup's is used before the answer", [status(), kept("riseup")])
    twin.click('[data-act="ask2"][data-arg="yes"]')
    if check(wait(lambda: status() == "on", 240, 2), "with the yes, the switch turns it on", status()):
        twin.open(window, "free")
        twin.same(".big", "and the switch says so")
        say("picture:", g.picture("window-on"))
        check(g.owner("Proxy") != proxy, "Windows sends browsers through knet")
        ip, land = browse()
        if not check(g.away(ip) and land, "a site in Edge sees another place", land):
            # to tell a browser that gave up from a tunnel that carries nothing
            say("a plain program through knet's proxy sees:", g.seen("--proxy", "socks5h://127.0.0.1:%s" % kept("proxy_port"))[1] or "nothing")
            say("what Edge got:", " ".join(g.owner("Get-Content C:\\t\\dom.txt -Raw -ErrorAction SilentlyContinue").split())[:300] or "nothing")
            say("what Edge said:", " ".join(g.owner("Get-Content C:\\t\\dom.err -Raw -ErrorAction SilentlyContinue").split())[:400] or "nothing")
        g.m.click(*twin.spot('[data-act="copyAddress"]'), 1280, 800)
        check(wait(lambda: clip() == ip, 30, 2), "Copy puts the address sites see into the clipboard", g.away(clip()) and [clip(), ip])
        g.m.click(*twin.spot(".big"), 1280, 800)
        check(wait(lambda: status() == "off", 120, 2), "a click on the switch turns it off", status())
        twin.open(window, "first")
        twin.same(".big", "and the switch says so")
        check(g.owner("Proxy") == proxy, "the proxy setting of Windows is as before", g.owner("Proxy"))
        ip, land = browse()
        if not check(ip in g.homes, "and Edge goes the normal way again", land):
            say("a plain program sees:", "home" if g.seen()[0] in g.homes else "not home")
            say("what Edge got:", " ".join(g.owner("Get-Content C:\\t\\dom.txt -Raw -ErrorAction SilentlyContinue").split())[:300] or "nothing")
            say("what Edge said:", " ".join(g.owner("Get-Content C:\\t\\dom.err -Raw -ErrorAction SilentlyContinue").split())[:400] or "nothing")
    twin.end()
    entry = r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\knet"
    line = g.owner("(Get-ItemProperty '%s').QuietUninstallString" % entry)
    if not check("uninstall" in line, "Windows lists it under Installed apps", line):
        return
    # Windows asks when there is something only an administrator can remove: knet's protected copy, its
    # service, or a rule named knet in Windows' firewall (the uninstaller looks for the same three). The
    # steps before this one leave some; when this step runs by itself there may be none.
    needs = g.owner(r"""
        $found = @()
        if (Test-Path "$env:ProgramFiles\knet") { $found += 'the protected copy' }
        if (Test-Path HKLM:\SYSTEM\CurrentControlSet\Services\knet) { $found += 'the service' }
        Get-NetFirewallRule -DisplayName knet -ErrorAction SilentlyContinue | ForEach-Object {
            $found += 'a firewall rule (' + $_.Direction + ' ' + $_.Action + ', ' + (($_ | Get-NetFirewallApplicationFilter).Program -replace '^.*\\', '') + ')' }
        $found -join '; '""", 120)
    g.owner("""Start-Process cmd.exe -WindowStyle Hidden -ArgumentList '/c "%s > C:\\t\\out.txt 2>&1"'""" % line.replace("'", "''"))
    if needs:
        say("an administrator is needed for:", needs)
        yes(g, "remove knet", comes=300)
    else:
        say("nothing here needs an administrator: Windows has nothing to ask")
    check(wait(lambda: g.owner("Test-Path '%s'" % entry) == "False" and "removed" in g.owner(r"Get-Content C:\t\out.txt -Raw"), 180, 3), "it is removed", g.owner(r"Get-Content C:\t\out.txt -Raw"))
    left = g.owner("""
        Test-Path "$env:LOCALAPPDATA\\Programs\\knet"; Test-Path "$env:ProgramFiles\\knet"; Test-Path HKCU:\\Software\\knet
        [bool](Get-ItemProperty HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run).knet
        'Programs', 'Desktop' | ForEach-Object { Test-Path "$([Environment]::GetFolderPath($_))\\knet.lnk" }""").split()
    check(left == ["False"] * 6, "no file, no shortcut and no setting of it is left", left)
    check(not g.processes() and not windows(), "no process and no window either", (g.processes(), windows()))
    now = network(g)
    check(now == g.before, "and Windows is as it was before knet", {k: v for k, v in now.items() if v != g.before[k]})


# --- from start to end ----------------------------------------------------------

def newest(g):
    return int(g.sys("(Get-WinEvent -LogName Application -MaxEvents 1).RecordId", 120) or 0)


def crashes(g, since):
    """What Windows wrote down about a knet.exe that crashed or hung."""
    return g.sys("""Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='Application Error', 'Application Hang'} -ErrorAction SilentlyContinue |
        Where-Object { $_.RecordId -gt %d -and $_.Message -like '*knet*' } | ForEach-Object { "$($_.TimeCreated.ToString('HH:mm:ss')) $($_.Message.Substring(0, 160))" }""" % since, 180)


def furnish(g, t):
    g.sys("'ok'", 300)
    g.sys("Set-Date -Date ([DateTimeOffset]::FromUnixTimeSeconds(%d).LocalDateTime) | Out-Null" % time.time())
    g.owner(LIB)
    g.sys(LIB)
    say("the machine is up after %.0f s" % (time.time() - t))
    g.sys(r"Remove-Item C:\t\knet -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force C:\t | Out-Null; icacls C:\t /grant 'owner:(OI)(CI)F' | Out-Null")
    g.m.put(a.dist, "C:/t/knet")
    say("the program is in it: %s files" % g.sys(r"(Get-ChildItem C:\t\knet -Recurse -File | Measure-Object).Count"))


def main():
    t = time.time()
    if a.here:
        m = winvm.current()
        g = Guest(m)
        with open(BEFORE) as f:
            g.__dict__.update(json.load(f))
        g.m.sys.close()
        g.m.owner.close()
    else:
        if winvm.load() and winvm.alive(winvm.load()["pid"]):
            winvm.down()
        m = winvm.up()
        g = Guest(m)
    try:
        if not a.here:
            furnish(g, t)
        since = newest(g)
        for name in [s for s in ORDER.split(",") if s in a.only.split(",")]:
            print("--- " + name, flush=True)
            t = time.time()
            try:
                globals()["stage_" + name](g)
            except Exception:
                check(False, "stage " + name + " broke off", traceback.format_exc())
                try:
                    g.picture("broke-" + name)
                except Exception:
                    pass
            say("%.0f s" % (time.time() - t))
        bad = crashes(g, since)
        check(since and not bad, "no program of knet crashed in all that", bad or since)
    finally:
        if not a.keep:
            winvm.down()
    print("%d failed" % len(FAILED))
    sys.exit(1 if FAILED else 0)


main()
