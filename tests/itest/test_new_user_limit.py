"""[connection] new_users_per_minute: a server-wide cap on newcomers without a login."""
from harness import Server

OPER = {"operators": [{"name": "boss", "password": "pw", "hosts": ["*@*"]}]}


def server(conn):
    s = Server(cfg=dict(OPER, accounts={"enabled": True}, security={"protection_file": "protection.toml"}))
    with open(f"{s.dir}/protection.toml", "w") as f:
        f.write("[connection]\n" + conn)
    return s


def late(s, nick, **kw):
    c = s.client(nick, register=False, **kw)
    c.send(f"NICK {nick}")
    c.send(f"USER {nick} 0 * :x")
    return c


def test_newcomers_past_the_limit_are_turned_away_but_logins_and_elines_get_in():
    # the harness's own "are services up" probe is the first of the three
    with server('new_users_per_minute = 3\nnew_users_startup_grace = "0"\n') as s:
        op = s.client("op")
        op.say("OPER boss pw", 1.0)
        op.say("MODE op +s", 0.3)
        u = s.client("alice")
        assert any("registered" in l.lower() for l in u.say("PRIVMSG NickServ :REGISTER secretpw1", 2.0))
        no = late(s, "third")
        no.expect(r"ERROR :.*Too many new users right now")
        late(s, "fourth").expect(r"ERROR :.*Too many new users")
        notes = [l for l in op.drain(0.6) if "New-user limit" in l]
        assert len(notes) == 1, notes
        assert any("3 per minute" in l and "2 turned away" in l for l in op.say("PROTECT", 0.5))
        sasl = late(s, "alice2", extra=["PASS alice:secretpw1"])
        sasl.expect(r" 001 ", 6)
        op.say("ELINE 127.0.0.1 1h :event", 0.4)
        late(s, "fifth").expect(r" 001 ")


def test_startup_grace_and_off():
    for conn in ("new_users_per_minute = 1\n", "new_users_per_minute = 0\nnew_users_startup_grace = \"0\"\n"):
        with server(conn) as s:
            keep = [late(s, f"u{i}") for i in range(4)]
            for c in keep:
                c.expect(r" 001 ")
