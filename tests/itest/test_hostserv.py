"""HostServ: ask for a vhost (staff answer), take an offered one (templates, group-only, expiry), and keep/drop/switch them."""
from harness import Server
from test_accounts import register
from test_accounts2 import ns
from test_groupserv import bot, gs, has
from test_vhost_accounts import host_of

ACC = {"accounts": {"enabled": True, "store_file": "acc.json", "admins": ["staffer"]}}


def hs(c, line, wait=0.8):
    return bot(c, "HostServ", line, wait)


def server(cooldown="0", extra=""):
    s = Server(cfg=ACC)
    s.services_tail = f'[hostserv]\ncooldown = "{cooldown}"\n{extra}'
    return s


def test_request_is_approved_or_rejected_by_staff():
    with server() as s:
        boss = register(s, "boss", "staffer", "password1")
        a = register(s, "alice", "alice", "password1")
        b = register(s, "bob", "bob", "password1")
        watch = s.client("watch")
        assert has(hs(watch, "REQUEST a.example.org"), "must be logged in")
        mine, theirs = hs(a, "HELP"), hs(boss, "HELP")
        for cmd in "REQUEST CANCEL OFFERLIST TAKE ON OFF LIST DROP".split():
            assert has(mine, f"  {cmd} ") and has(theirs, f"  {cmd} "), cmd
        for cmd in "WAITING ACTIVATE REJECT OFFER UNOFFER SET DEL LISTVHOST".split():
            assert has(theirs, f"  {cmd} ") and not has(mine, f"  {cmd} "), cmd
            assert has(hs(boss, f"HELP {cmd}", 0.4), "Example"), cmd
        assert has(a.say("HELP HS", 0.8), "Shorthand for /msg HostServ")
        assert has(hs(a, "WAITING"), "Permission denied") and has(hs(a, "SET alice x.example.org"), "Permission denied")
        assert has(hs(a, "REQUEST nodot"), "needs a dot") and has(hs(a, "REQUEST a.example/24"), "CIDR")
        boss.drain(0.05)
        assert has(hs(a, "REQUEST first.example.org"), "requested")
        assert boss.saw(r"alice requests vhost first\.example\.org", 2), "staff are told"
        hs(a, "REQUEST coffee.example.org")
        assert not boss.saw(r"alice requests", 0.5), "a changed request doesn't alert them again"
        r = hs(boss, "WAITING")
        assert has(r, "alice: coffee.example.org") and not has(r, "first.example.org"), r
        a.drain(0.05)
        assert has(hs(boss, "ACTIVATE alice"), "approved")
        assert a.saw(r"coffee\.example\.org was approved", 2)
        assert host_of(watch, "alice") == "coffee.example.org"
        assert has(hs(b, "REQUEST coffee.example.org"), "belongs to someone else")
        hs(b, "REQUEST taken.example.org")
        hs(boss, "SET alice taken.example.org")
        assert has(hs(boss, "ACTIVATE bob"), "already belongs to alice"), "given away while it waited"
        hs(boss, "DEL alice taken.example.org")
        hs(a, "ON coffee.example.org")
        # rejected while away: a memo says why
        hs(b, "REQUEST staff.example.org")
        ns(b, "LOGOUT", 1.0)
        assert has(hs(boss, "REJECT * looks like staff"), "bob: staff.example.org rejected")
        ns(b, "IDENTIFY bob password1", 1.0)
        assert has(bot(b, "MemoServ", "READ NEW", 1.2), "looks like staff")
        assert has(hs(boss, "WAITING"), "No vhost requests")
        # off and on again, then dropped
        hs(a, "OFF")
        assert host_of(watch, "alice") != "coffee.example.org"
        hs(a, "ON")
        assert host_of(watch, "alice") == "coffee.example.org"
        assert has(hs(a, "LIST"), "coffee.example.org [in use]")
        assert has(hs(boss, "LIST *.example.org"), "alice")
        assert has(hs(a, "DROP coffee.example.org"), "dropped")
        assert host_of(watch, "alice") != "coffee.example.org"
        # staff give and take
        hs(boss, "SET alice vip.example.org")
        assert host_of(watch, "alice") == "vip.example.org"
        hs(boss, "DEL alice")
        assert host_of(watch, "alice") != "vip.example.org"


def test_offers_are_taken_without_approval():
    with server() as s:
        boss = register(s, "boss", "staffer", "password1")
        a = register(s, "alice", "alice", "password1")
        b = register(s, "bob", "bob", "password1")
        watch = s.client("watch")
        assert has(gs(a, "REGISTER !helpers"), "registered")
        assert has(hs(boss, "OFFER $account.users.example.org Everyone's"), "now on offer")
        assert has(hs(boss, "OFFER +30d !helpers helper.example.org"), "now on offer to !helpers")
        assert has(hs(boss, "OFFER bad host@x"), "can't be a vhost") or has(hs(boss, "OFFER ho@st"), "can't be a vhost")
        r = hs(b, "OFFERLIST")
        b.drain(0.05)
        b.send("HS OFFERLIST")
        assert b.saw(r"HostServ.*bob\.users\.example\.org", 2), "/HS is a shorthand"
        assert has(r, "-> bob.users.example.org") and not has(r, "helper.example.org"), r
        assert has(hs(b, "TAKE helper.example.org"), "isn't on offer"), "group offers are for members"
        assert has(hs(b, "TAKE"), "bob.users.example.org"), "the only one open to him"
        assert host_of(watch, "bob") == "bob.users.example.org"
        assert has(hs(a, "OFFERLIST"), "day(s) left")
        hs(a, "TAKE 2")
        assert host_of(watch, "alice") == "helper.example.org"
        assert has(hs(boss, "UNOFFER 1"), "no longer offered")
        assert not has(hs(b, "OFFERLIST"), "users.example.org")
        # a dropped group takes its offers along
        assert has(gs(a, "DROP !helpers"), "dropped")
        assert has(hs(boss, "OFFERLIST"), "Nothing is on offer")


def test_cooldown_and_requests_off():
    with server("1d") as s:
        boss = register(s, "boss", "staffer", "password1")
        a = register(s, "alice", "alice", "password1")
        hs(boss, "OFFER one.example.org")
        assert has(hs(a, "TAKE 1"), "Your vhost is now one.example.org")
        assert has(hs(a, "TAKE 1"), "Please wait")
        assert has(hs(a, "REQUEST two.example.org"), "Please wait")
    with server(extra="requests = false\n") as s:
        a = register(s, "alice", "alice", "password1")
        assert has(hs(a, "REQUEST two.example.org"), "requests are off")
    with server(extra="enabled = false\n") as s:
        a = register(s, "alice", "alice", "password1")
        assert has(a.say("WHOIS HostServ", 0.8), " 401 ")


def test_request_cancel_loop_alerts_staff_once():
    with server() as s:
        boss = register(s, "boss", "staffer", "password1")
        a = register(s, "alice", "alice", "password1")
        boss.drain(0.05)
        hs(a, "REQUEST one.example.org")
        assert boss.saw(r"alice requests vhost one", 2)
        assert has(hs(a, "CANCEL"), "withdrawn")
        assert has(hs(a, "REQUEST two.example.org"), "requested")
        assert not boss.saw(r"alice requests", 0.8), "CANCEL + REQUEST can't be looped to flood staff"
        assert has(hs(boss, "WAITING"), "two.example.org")


def test_staff_approve_what_they_saw():
    with server() as s:
        boss = register(s, "boss", "staffer", "password1")
        a = register(s, "alice", "alice", "password1")
        for bad in ("-x.example.org", ".x.example.org", "x.example.org.", "x..example.org", "x.example.org-"):
            assert has(hs(a, f"REQUEST {bad}", 0.4), "can't be a vhost"), bad
        assert has(hs(a, "OFF"), "no vhost on")
        boss.drain(0.05)
        hs(a, "REQUEST tea.example.org")
        assert boss.saw(r"alice requests vhost tea", 2)
        for cmd, host in (("ACTIVATE alice", "admin.example.org"), ("ACTIVATE *", "root.example.org")):
            hs(a, f"REQUEST {host}")  # no second alert: staff still think it is the one before
            r = hs(boss, cmd)
            assert has(r, f"now asks for {host}") and not has(r, "approved"), r
        assert has(hs(boss, "ACTIVATE alice"), "root.example.org approved"), "shown now, so it goes through"
        hs(a, "REQUEST late.example.org")
        assert has(hs(boss, "WAITING"), "late.example.org") and has(hs(boss, "ACTIVATE alice"), "late.example.org approved")


def test_account_offer_never_gives_out_someone_elses_host():
    # "a_b" and "a-b" both expand to a-b.users.example.org
    with server() as s:
        boss = register(s, "boss", "staffer", "password1")
        a = register(s, "a_b", "a_b", "password1")
        b = register(s, "a-b", "a-b", "password1")
        hs(boss, "OFFER $account.users.example.org")
        assert has(hs(a, "TAKE 1"), "is now a-b.users.example.org")
        assert has(hs(b, "TAKE 1"), "belongs to someone else")
