# ssh-sieve

Forward only the SSH keys a host needs, from whichever agents hold them.

## About

If you run several SSH agents, such as `ssh-agent`, 1Password and Secretive, ssh
can only talk to one of them at a time. And if you forward an agent to a host,
that host can ask to use every key in it.

ssh-sieve sits in front of your agents and gives you:

- **One socket for everything.** Local programs see the keys from all your
  agents, and each request goes to the agent that has the key.
- **One socket per host.** `workbox` sees only the keys you list for `workbox`.
- **Touch ID for the keys you choose**, on macOS, whichever agent holds them.
- **A record of every signature.** Each host has its own log, which says which key
  was used and what for, such as `to log in as root`.

It never holds private keys, and your agents still ask for approval as they do
now. There is no service to install: ssh starts each socket when it needs one.

[ssh-agent-mux](https://github.com/overhacked/ssh-agent-mux) also combines several
agents into one socket, and runs as a system service. ssh-sieve adds a socket per
host with only the keys you list, a log of what each signature was for, and needs
no service.

[authsock-warden](https://github.com/kawaz/authsock-warden) also makes sockets that
show only some keys, chosen with filters, and can load keys from 1Password and sign
with them itself. ssh-sieve takes an exact list of keys for each host, and leaves
the keys and the approvals to your agents.

# ⚠️ `ssh -A` overrides your per-host keys on OpenSSH 10.7 and later

`-A` means "forward my agent", and with ssh-sieve your agent holds the keys from
all your agents. So what `workbox` gets depends on how you connect:

| Command | Before OpenSSH 10.7 | OpenSSH 10.7 and later |
|---|---|---|
| `ssh workbox` | The keys you listed | The keys you listed |
| `ssh -A workbox` | The keys you listed | **Every key** |

You do not need `-A` for a host with a rule in `~/.ssh/config`, because the rule
already turns forwarding on. For a host without one, `-A` or `ForwardAgent yes`
forwards every key on any version. `ssh -V` shows which version you have.

## Installation

You need macOS or Linux, and OpenSSH 8.9 or later.

Download the file for your system from the
[releases page](https://github.com/pjlsergeant/ssh-sieve/releases), check it against
`SHA256SUMS`, and put `ssh-sieve` in `~/bin`. On macOS, a file downloaded with a
browser is blocked because it is not signed: run
`xattr -d com.apple.quarantine ~/bin/ssh-sieve`.

Or build it from this directory, with Go 1.24 or later:

```sh
mkdir -p ~/bin ~/.config/ssh-sieve
go build -o ~/bin/ssh-sieve .
```

The rest of this file assumes that `~/bin` is in your `PATH`.

## Quick start

**1. List your agents** in `~/.config/ssh-sieve/config`. These are the usual macOS
paths. On Linux, use the paths your own agents have, such as
`~/.1password/agent.sock`:

```
upstream secretive ~/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh
upstream 1password ~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock
```

**2. Check that it can see them:**

```sh
ssh-sieve status
```

**3. Add this to the top of `~/.ssh/config`**, before any other `IdentityAgent` or
`ForwardAgent`. ssh uses the first one it finds, so any later in the file no
longer count where these rules apply:

```ssh-config
# Everyday use: every key from every agent
Match exec "~/bin/ssh-sieve ensure --all"
    IdentityAgent ~/.ssh-sieve/+all.sock

# workbox gets only these two keys
Match originalhost workbox exec "~/bin/ssh-sieve ensure %n ~/.ssh/work.pub ~/.ssh/deploy.pub"
Match originalhost workbox
    ForwardAgent ~/.ssh-sieve/%n.sock

# Ends the rules above, so that the rest of the file applies to every host
Match all
```

The `.pub` files say which keys to allow. The private keys stay in your agents.

**4. Connect and look:** `ssh-add -L` on `workbox` should list those two keys and
nothing else.

> [!IMPORTANT]
> Keep the two `workbox` rules separate. If `ensure` fails, ssh must still be
> pointed at that host's own socket, not at a `ForwardAgent yes` further down.

The list controls what is forwarded. When you log in to `workbox` yourself, ssh
may still offer it any of your public keys, as it does with any server.

## Usage

### Commands

| Command | What it does |
|---|---|
| `ssh-sieve status` | Shows your agents, their keys, and the sockets |
| `ssh-sieve ensure NAME KEY.pub...` | Starts or updates a socket with only these keys |
| `ssh-sieve ensure --all` | Starts the socket with every key |
| `ssh-sieve stop NAME` | Stops one socket |
| `ssh-sieve stop --all` | Stops the socket with every key, and only that one |
| `ssh-sieve stop --every` | Stops every socket |
| `ssh-sieve version` | Shows which build this is |

### Programs that use `SSH_AUTH_SOCK`

Put this in your shell profile:

```sh
~/bin/ssh-sieve ensure --all && export SSH_AUTH_SOCK=~/.ssh-sieve/+all.sock
```

`ssh-add` can then list keys but not add, remove or lock them. For that, point it
at the original agent: `SSH_AUTH_SOCK=/path/to/agent.sock ssh-add ...`.

### Shared connections

If you use `ControlMaster`, put `%n` in your `ControlPath`, for example
`~/.ssh/cm-%n-%C`. Without it, two names for the same machine share one
connection, and the second gets the keys forwarded for the first.

A connection opened with `ssh -A` keeps forwarding every key until it closes,
even if a plain `ssh workbox` reuses it.

### Changing a host's keys

Edit the list in `~/.ssh/config`. It takes effect the next time ssh runs
`ensure` for that host, including for sessions that are already open.

When you remove a key, check that `ensure` succeeded. If it fails, for example
because a file name is mistyped, the host keeps its old list.

`ssh-sieve stop NAME` cuts a host off only until `ensure` runs for it again. To
end its access for good, close the session and remove its rules.

### Upgrading

Replace the program. The next `ensure` restarts a socket that runs another
version. A socket that nothing runs `ensure` for stays on the old version:
`status` shows it, and `ssh-sieve stop --every` stops it.

## Configuration

`~/.config/ssh-sieve/config` also takes a timeout, shown here with its default.
Put comments on their own lines.

```
# How long to wait for an agent to connect and list its keys
timeout 3s
```

Each `upstream NAME PATH` line adds an agent. Paths may contain spaces, and must
start with `/` or `~/`. An ssh-sieve socket cannot be an upstream. Changes apply
to new connections.

### Asking for Touch ID (macOS)

To approve every use of a key yourself, name its public key in the config:

```
touch-id ~/.ssh/deploy.pub
```

Add a line for each key, then run `ssh-sieve stop --every`, so that no open
connection carries on without it. It applies on every socket, whichever agent
holds the key. Each signature needs its own approval, including when you log in
somewhere yourself.

- The prompt comes from `osascript`, and looks like
  `let 【workbox】 use the SSH key 「deploy.pub」 to log in as 『root』`. For the
  `--all` socket it cannot say which program or host is asking.
- The agent may still ask for its own approval afterwards.
- You can use your password instead, so it works with the lid closed.
- If you cancel, do not answer within a minute, or the prompt cannot be shown,
  nothing is signed. That socket then refuses the key for 5 seconds, and for
  twice as long each time it happens again, up to 10 minutes. The same goes for a
  host that gives up while the prompt is showing. Approving the key, or
  `ssh-sieve stop NAME`, resets this.
- Only one prompt shows at a time. Other requests wait their turn.
- A certificate and its plain key count as the same key.
- If a named file cannot be read, ssh-sieve signs nothing. But `ensure --all` then
  fails too, so your own `ssh` falls back to `SSH_AUTH_SOCK`: if that is the
  original agent, it does not ask.

### Agents whose path changes

For an agent whose path changes, such as the one built in to macOS, use
`${SSH_AUTH_SOCK}` as the path. ssh-sieve remembers the last agent it pointed to in
a local terminal, and ignores itself and forwarded agents.

## What it does with requests

- **Listing** asks every agent and shows only the allowed keys. An agent that is
  down or slow is skipped.
- **Signing** goes only to the agent that has the key. If several have it, the
  first in the config is used, and if that one refuses, the others are not tried.
- **Everything else** is refused, so a host cannot add, remove or lock keys. Run
  `ssh-add` against the original agent instead.
- **Mistakes grant nothing new.** Unknown settings and unreadable key files are
  errors, and the socket keeps the key list it had.

The log takes the purpose from the data being signed, not from what the host
says about it:

| It says | The signature is for |
|---|---|
| `to log in as USER` | An SSH login. It does not say to which server. |
| `with ANOTHER key or certificate...` | A login that names a different key than the one requested. With certificates this can be a real login. |
| `for git signing` | Something signed the way git signs commits and tags |
| `for NAMESPACE` | Anything else signed the way `ssh-keygen -Y sign` does |
| `for UNRECOGNISED data` | Something ssh-sieve does not know. Look into it if you did not expect it. |

## Security

- **A host can ask to use its keys while you are connected**, and so can anyone
  with root on it, as with any agent forwarding. Use an agent that asks for
  approval if that matters.
- **One approval may cover several hosts.** Your agents see every request as
  coming from ssh-sieve. On the one Mac where this was tried, 1Password asked
  again for a second host, but that is not a guarantee. Try it on yours, or set
  the agent to ask every time.
- **An SSH certificate and its plain key share one private key.** To use both,
  list both. But listing one does not keep a hostile host from using the other.
- **Restrictions set with `ssh-add -h` keep working** if every agent that holds
  the key has them. An unrestricted copy in another agent can still be used.
- **It does not protect keys from other programs running as you.** That includes
  `touch-id`: such a program can ask the original agent directly.

## Troubleshooting

Each socket has a log in `~/.ssh-sieve/NAME.log`. It has every signature, and up to
200 other lines an hour, such as refused requests. Listing keys is not logged.
The log keeps 10 to 20 MB.

- **A key is missing:** run `ssh-sieve status`. If an agent is `unavailable`
  because it waits for you to unlock it, try a longer `timeout`.
- **A server says "Too many authentication failures":** ssh offered it too many
  keys before the right one. Name the key for that host with
  `IdentityFile ~/.ssh/work.pub` and `IdentitiesOnly yes`.
- **An unrelated agent asks to be unlocked:** a list request goes to every agent,
  whichever host it came from.
- **`agent not known yet`:** run `ssh-sieve status` in a local terminal where
  `SSH_AUTH_SOCK` is that agent, not ssh-sieve.
- **Two hosts share a socket on macOS:** names that differ only in upper and
  lower case do.

## Development

There are no dependencies outside the Go standard library. The tests run the real
program against OpenSSH's own `ssh-agent`, `ssh` and `sshd`:

```sh
go vet ./... && go test -race ./...
```

They pass on Linux with OpenSSH 10.0 and 10.7, and on macOS 15 with 10.6. CI only
runs them on Linux, so run them on a Mac before a release.

## License

[MIT](LICENSE)
