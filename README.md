# SSHOQ: faster and rich secure shell using QUIC and HTTP/3

This repo is a fork of https://github.com/francoismichel/ssh3 as the original repo seems quite abandoned. A number of community PRs has been merged into this fork and light maintenance of this repo will resume going forward. Please still raise your issues in the original repo, but feel free to PR here.

The renaming to "SSHOQ" (SSH Over QUIC) which is a better, easily pronounceable name that specifies that this is different software to SSH, not a next version of SSH.

In a nutshell, SSHOQ uses [QUIC](https://datatracker.ietf.org/doc/html/rfc9000)+[TLS1.3](https://datatracker.ietf.org/doc/html/rfc8446) for
secure channel establishment and the [HTTP Authorization](https://www.rfc-editor.org/rfc/rfc9110.html#name-authorization) mechanisms for user authentication.

Notable features:

- Significantly faster session establishment than SSH
- The server endpoint can be hidden (by a long URL path), meaning less bruteforce attacks
- New HTTP authentication methods such as [OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749) and [OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html) in addition to classical SSH authentication
- Invisible to port scanning attacks due to UDP
- UDP port forwarding in addition to classical TCP port forwarding
- SSH agent forwarding with the classical `-A` flag
- Pinning a server certificate by its host hash (`-host-hash`, `HostHash` in `~/.ssh/config`), instead of trusting it by answering a prompt

SSHOQ implements the common password-based and public-key (RSA and EdDSA/ed25519) authentication methods. It also supports new authentication methods such as OAuth 2.0 and allows logging in to your servers using your Google/Microsoft/Github accounts.

## Installing SSHOQ

You can either download the last [release binaries](https://github.com/h4sh5/sshoq/releases),
[install it using `go install`](#installing-ssh3-and-sshoq-server-using-go-install) or generate these binaries yourself by compiling the code from source.


### Installing sshoq and sshoq-server using Go install
```bash
go install github.com/h4sh5/sshoq/cmd/...@latest
```

### Running with Docker

The docker image is published to the Github Container Registry (GHCR) with github actions workflows. You can simply run the client and server like this:

client

```bash
docker run --rm -it ghcr.io/h4sh5/sshoq:main sshoq <args>
```

server

```bash
docker run --rm -it ghcr.io/h4sh5/sshoq:main sshoq-server <args>
```


### Compiling SSHOQ from source
You need a recent [Golang](https://go.dev/dl/) version to do this.
Downloading the source code and compiling the binaries can be done with the following steps:

```bash
git clone https://github.com/h4sh5/sshoq
cd sshoq
make
```

You will find the built client and server binaries in `bin/`

### Running the integration tests locally

The integration tests (`integration_tests/`) need a running sshoq-server, SSH
keys and system users to exercise the client/server behaviour. On GitHub
Actions these prerequisites are set up by the workflow, but you can also
create them locally with the provided script (Linux and root privileges
required):

```bash
sudo ./setup_integration_tests.sh
```

The script generates a self-signed certificate and the test SSH keys (in
`/tmp/sshoq-integration-tests` by default, override with
`SSH3_INTEGRATION_TESTS_KEY_DIR`), creates the `ssh3-testuser` and
`ssh3-ecdsa-testuser` users and populates their `.ssh3/authorized_identities`.
It is idempotent, so it can safely be re-run. If `openssh-client`, `openssl`
or a C compiler are missing they are installed through `apt-get`.

Then run the tests (root privileges are needed: the suite writes into the test
user's home directory):

```bash
sudo -E PATH=$PATH make -e integration-tests
```

This is equivalent to `sudo make integration-tests-setup && sudo -E PATH=$PATH make -e integration-tests`.


## Deploying an SSHOQ server

> [!NOTE]
> SSHOQ can be run without root in single-user mode, but the server must be run with **root priviledges** to login as other users


> [!NOTE]
> As SSHOQ runs on top of HTTP/3, a server needs an X.509 certificate and its corresponding private key. Public certificates can be generated automatically for your public domain name through Let's Encrypt using the `-generate-public-cert` command-line argument on the server. Alternatively you can generate a self-signed one using the `-generate-selfsigned-cert` command-line argument. Self-signed certificates provide you with similar security guarantees to SSHv2's host keys mechanism, with the same security issue of potential MITM attacks during your first connection.

The following command starts a public SSHOQ server on port 443 with a valid Let's Encrypt public certificate
for domain `my-domain.example.org` and answers to new sessions requests querying the `/secret-sshoq-server` URL path:

    sudo sshoq-server -generate-public-cert my-domain.example.org -url-path /secret-sshoq-server

If you don't have a public domain name (i.e. only an IP address), you can either use an existing certificate
for your IP address using the `-cert` and `-key` arguments or generate a self-signed certificate using the
`-generate-selfsigned-cert` argument.

If you have existing certificates and keys, you can run the server as follows to use them=

    sudo sshoq-server -cert /path/to/cert/or/fullchain -key /path/to/cert/private/key -url-path /secret-sshoq-server

#### Keeping the private key in a TPM 2.0 (`-key-pkcs11`)

The private key does not have to be a file: with `-key-pkcs11`, the server signs its
TLS handshakes with a key held on a PKCS#11 token, typically a non-exportable key in a
TPM 2.0 through [tpm2-pkcs11](https://github.com/tpm2-software/tpm2-pkcs11). The
certificate stays a file (`-cert`), and the default `-key` file behaviour is unchanged
when `-key-pkcs11` is absent:

    sudo sshoq-server -cert /path/to/cert.pem -key-pkcs11 "pkcs11:object=sshoq-server-key;type=private;pin-source=env:SSHOQ_PKCS11_PIN" -url-path /secret-sshoq-server

The argument is a [RFC 7512 PKCS#11 URI](https://www.rfc-editor.org/rfc/rfc7512) naming
the key by its `object` label and/or `id`, optionally selecting the token with
`slot-description`/`slot-manufacturer`/`slot-model`/`slot-serial`. The token PIN comes
from `pin-value=` in the URI, or better `pin-source=env:NAME` (a `file:PATH` is accepted
too); never put secrets in a command line visible to every process. The optional
`-pkcs11-module` flag (or the `SSHOQ_PKCS11_MODULE` variable) points at the PKCS#11
library; without it the usual tpm2-pkcs11 install locations are tried, on both Linux
(distro package paths) and macOS (Homebrew paths).

This requires a binary built with the `pkcs11` build tag, which links the PKCS#11
library dynamically and needs cgo:

    make GO_TAGS=pkcs11 build

Supported keys: RSA (PKCS#1 v1.5 and PSS) and ECDSA on P-256/P-384/P-521, plus Ed25519
on tokens that expose it. A token-backed key changes nothing for the clients: the
server still announces its host hash from the certificate file, and the signature of
each handshake is produced inside the chip.

**Step by step on Linux**, from the bare TPM to a running server:

    # 1. packages (rpm distros: tpm2-tss tpm2-tools tpm2-pkcs11)
    sudo apt install tpm2-tools tpm2-pkcs11 libtss2-tcti-device0

    # 2. one-time initialisation of the TPM and of the tpm2-pkcs11 database,
    #    as the user that will run the server; the default TCTI is /dev/tpmrm0
    tpm2_startup -c
    tpm2_ptool init
    tpm2_ptool addtoken --pid=1 --label=sshoq --sopin=SOPIN --userpin=USERPIN

    # 3. the signing key itself, never to leave the chip
    tpm2_ptool addkey --label=sshoq --userpin=USERPIN --algorithm=ecc256 --id=01

    # 4. find the PKCS#11 URI of the new key (the object= name it was given)
    p11tool --provider=/usr/lib/tpm2_pkcs11.so --list-privkeys USERPIN

    # 5. a certificate for it, signed by your CA (or self-signed): OpenSSL 3 with
    #    the PKCS#11 provider asks the token itself to sign the CSR
    openssl req -new -provider pkcs11 \
        -key "pkcs11:object=key_1;id=%01" \
        -subj "/CN=my-server.example.org" -addext "subjectAltName=DNS:my-server.example.org" \
        -out sshoq.csr
    #    then sign sshoq.csr with your CA, or with the -generate-selfsigned-cert
    #    alternative made outside of sshoq, and keep the result as the -cert file

    # 6. run the server: the key stays in the TPM, only the certificate is read
    make GO_TAGS=pkcs11 build
    SSHOQ_PKCS11_PIN=USERPIN bin/sshoq-server -cert /path/to/cert.pem \
        -key-pkcs11 "pkcs11:object=key_1;id=%01;type=private;pin-source=env:SSHOQ_PKCS11_PIN" \
        -url-path /secret-sshoq-server

If the machine runs a systemd service, pass the PIN in the unit's `Environment=`, or
with `pin-source=file:` pointing at a file readable only by the server user.

**On macOS**: the Apple T2/Apple Silicon TPM is not exposed to user space, so a
macOS `sshoq-server` can only use a TPM through `brew install tpm2-pkcs11` with an
external USB/SPI TPM 2.0. The macOS hardware key that is always present is the
Secure Enclave, which is the client login path described
[below](#logging-in-with-a-hardware-backed-key); the server's `-key-pkcs11` flag and
the same PKCS#11 library paths work on it all the same once a token exists (build
with `GO_TAGS=pkcs11`, cgo toolchain included).

Whichever certificate it uses, a server announces its **host hash** when it starts, both on its
terminal and in its log file:

```
Server host hash: SHA256 n4dQLnmp0xyyQ8DWnBXpB7yFjor7QNeX7b2b0nH+BJA= (clients can pin this certificate with -host-hash "SHA256 ...", or with the HostHash directive in ~/.ssh/config)
```

That hash is what the clients of this server pin it with, so that they never have to be asked whether
they trust it: see [pinning a server certificate](#pinning-a-server-certificate--host-hash).

Deploy on a different address and port:

`sshoq-server -bind 0.0.0.0:8443 -url-path /secret-sshoq-server`

`sshoq-server -bind 127.0.0.1:8443 -url-path /secret-sshoq-server`

### Deploying with docker compose

It's probably safer to deploy with docker compose for now. Use the docker-compose.yml provided.

### Deploying with systemd

An example systemd file has been provided at [sshoq.service](systemd/sshoq.service) - the command line arguments should be changed to fit your configuration, but overall it just works.


The sshoq-server binary should be copied to /usr/sbin/ for the example systemd configuration to work.

Copy the sshoq.service file to `/etc/systemd/system/sshoq.service` then run:

```sh
sudo systemctl enable sshoq
sudo systemctl start sshoq
sudo systemctl status sshoq
```

That should install the service and start it and show the status.

### Remote registration of an SSHOQ server (`sshoq-server -R`)

A server that sits behind a NAT or a firewall can dial *out* to a public SSHOQ
server and ask it to open a port on its localhost which reaches the private
server, using the `-R` (`-remote-forward`) parameter of `sshoq-server`:

`sshoq-server -R user@example.com:4443/sshoq-remote%4444 -R-identity ~/.ssh/id_ed25519`

This connects to the SSHOQ server running on `example.com` on port 4443 at the
URL path `/sshoq-remote`, authenticating as `user` with the private key given
by `-R-identity` (repeatable; the default `~/.ssh` keys are used if absent),
and opens UDP port **4444** on the remote host's **localhost** only. From then
on, anybody on the remote host can use port 4444 to reach this server as if it
were a normal SSHOQ server, pointing their client at the URL path of the
*local* server:

`sshoq user@localhost:4444/sshoq-local-path -i /path/to/private_key "hostname"`

Because the users connecting through the forwarded port still authenticate on
the local server, as the very user which runs `sshoq-server`, the `-rpub`
(`-remote-public-key`) parameter authorizes the public key they will use:

`sshoq-server -R user@example.com:4443/sshoq-remote%4444 -R-identity ~/.ssh/id_ed25519 -rpub "ssh-ed25519 AAAA... alice-laptop" -rpub /home/me/bob.pub`

`-rpub` takes either a public key given directly as a string or the name of a
file containing one (any algorithm OpenSSH keys support: `rsa`, `dsa`,
`ecdsa`, `ed25519`, and the security-key variants); it may be repeated.

The `-pubkey` flag does the same for any server, with no relation to `-R`:

`sshoq-server -pubkey "ssh-ed25519 AAAA... carol-server"`

**Nothing is ever written to `~/.ssh3/authorized_identities`** (nor to
`~/.ssh/authorized_keys`), on either side of the connection: `-rpub` and
`-pubkey` keys are authorized in the memory of the running server only, and
stop being accepted as soon as it stops. This works on the `-R` side (keys for
the users connecting through the forwarded port) as well as on the relay side
(a key for the tunnel itself, in place of an `authorized_keys` entry), and
survives restarts simply by repeating the flag.

Notes:
- `-R-insecure` skips the certificate verification of the remote server, which
  is handy with self-signed certificates; otherwise the remote certificate must
  be verifiable by the system CAs or known from `~/.ssh3/known_hosts`.
- The tunnel reconnects automatically if the remote server or the network goes
  down; the port on the remote side lives as long as the tunnel connection.
- The destination on the local host defaults to this server's own `-bind` port
  on localhost and can be spelled out explicitly:
  `-R user@example.com:4443/sshoq-remote%4444@127.0.0.1@8443`.
- Since the forwarding carries QUIC datagrams, the usual MTU caveats of SSHOQ
  UDP forwarding apply.

### Authorized keys and authorized identities
By default, the SSHOQ server will look for identities in the `~/.ssh/authorized_keys` and `~/.ssh3/authorized_identities` files for each user.
`~/.ssh3/authorized_identities` allows new identities such as OpenID Connect (`oidc`) discussed [below](#openid-connect-authentication-still-experimental).
Popular key types such as `rsa`, `ed25519` and keys in the OpenSSH format can be used.

## Using the SSHOQ client
Once you have an SSHOQ server running, you can connect to it using the SSHOQ client similarly to what
you did with your classical SSHv2 tool.

Biggest difference is that the **URL path has to match between the client and the server**. This prevents bruteforcing attacks when attackers don't know what the url path is.

### Private-key authentication
You can connect to your SSHOQ server at my-server.example.org listening on `/my-secret-path` using the private key located in `~/.ssh/id_rsa` with the following command:

      sshoq -i ~/.ssh/id_rsa username@my-server.example.org/my-secret-path

### Logging in with a hardware-backed key

The client can authenticate with a key that never leaves a chip, the same idea as the
server's [-key-pkcs11](#keeping-the-private-key-in-a-tpm-20-key-pkcs11) but for login
identities: your key is a non-exportable object in hardware, the SSH agent holds the
token handle, and the sshoq client signs the login challenge through the agent, over
the usual `SSH_AUTH_SOCK`. No sshoq binary needs rebuilding for this, in either case:
the PKCS#11 or security-key plumbing lives in `ssh-add` and the agent, and sshoq
understands the keys the agent then advertises (`sk-ecdsa`, `sk-ed25519`,
`ecdsa-sha2-nistp256` and `ssh-rsa`).

Use an **ECDSA P-256** or **RSA** key: the login tokens are JWTs, and the SSHOQ
authentication protocol signs them with `ES256` or `RS256` (security keys with
the `sk-ES256`/`sk-EdDSA` variants noted below) - EC P-384/P-521 keys are
refused at login rather than silently downgraded.

**macOS - Secure Enclave.** macOS builds SSH keys in the Secure Enclave through
CryptoTokenKit and hands them to the agent as `sk-ecdsa-sha2-nistp256@openssh.com`:

    # 1. create the non-exportable key in the Secure Enclave (Touch ID on every use)
    sc_auth create-ctk-identity -l ssh -k p-256-ne -t bio

    # 2. load it into the SSH agent through Apple's keychain provider
    ssh-add -K -S /usr/lib/ssh-keychain.dylib

    # 3. install the public key the agent now lists, as for any SSH key
    ssh user@my-server.example.org "mkdir -p ~/.ssh && echo '$(ssh-add -L)' >> ~/.ssh/authorized_keys"

    # 4. log in: the sshoq client finds the sk-ecdsa key through SSH_AUTH_SOCK
    sshoq username@my-server.example.org/my-secret-path

The signature is made inside the Secure Enclave when the Touch ID prompt is accepted;
neither sshoq nor anything else running as you can export or replay the key itself.
FIDO security keys, which arrive in the agent under the same `sk-ecdsa`/`sk-ed25519`
types, work the same way. (macOS 26 stock OpenSSH: `ssh-keygen -K` with
`SSH_SK_PROVIDER=/usr/lib/ssh-keychain.dylib` downloads the key pair to files instead -
and note `-k`, lowercase, is unrelated: that is key revocation lists.)

A word on the wire format, because it bites on upgrades: a security key does not
sign the login token itself. Like OpenSSH, the chip signs a block that bundles the
token with the key's application string (`ssh:`) plus its user-presence flags and
signature counter, and those five bytes come back from the agent next to the
signature. sshoq carries them inside the signature field, under its own JWT
algorithms `sk-ES256` and `sk-EdDSA`, so the server can rebuild the block the chip
actually signed - a plain-`ES256` check of the same bytes always fails
(`token signature is invalid: crypto/ecdsa: verification error` in the server log,
against the *correct* key). Both client and server must therefore know these
algorithms: update both sides before testing an `sk-*` identity, and note that
`sk-*` identities only accept the security-key algs and plain identities only the
plain ones, so a token cannot negotiate its way onto the wrong kind of key.

**Linux - TPM 2.0.** With [tpm2-pkcs11](https://github.com/tpm2-software/tpm2-pkcs11)
the TPM speaks PKCS#11, and `ssh-add -s` puts a token's keys into the agent:

    # 1. packages (rpm distros: tpm2-tss tpm2-tools tpm2-pkcs11)
    sudo apt install tpm2-tools tpm2-pkcs11

    # 2. one-time: initialise the TPM and the tpm2-pkcs11 database (see the
    #    server section above for the same steps in more detail)
    tpm2_startup -c && tpm2_ptool init
    tpm2_ptool addtoken --pid=1 --label=login --sopin=SOPIN --userpin=USERPIN
    tpm2_ptool addkey --label=login --userpin=USERPIN --algorithm=ecc256 --id=01

    # 3. load the token's keys into the running ssh-agent (asks for USERPIN)
    ssh-add -s /usr/lib/tpm2_pkcs11.so
    ssh-add -L    # the ecdsa-sha2-nistp256 public key of the token

    # 4. install that public key on the server, then log in
    ssh-add -L | ssh user@my-server.example.org "mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys"
    sshoq username@my-server.example.org/my-secret-path

A distribution configured with p11-kit can skip the module path: `ssh-add -s` against
`/usr/lib/.../pkcs11/p11-kit-client.so` sees every registered token, TPM included.
Unlike a TPM-held TLS host key, nothing about the server changes: the public key lands
in `authorized_keys` exactly like a software key's.

### Custom config directory

By default the SSHOQ client stores its configuration data (such as the `known_hosts` file and the OIDC issuer config) in `~/.ssh3`. You can override this directory with the `-config-dir` flag:

`sshoq -config-dir /path/to/my/config username@my-server.example.org/my-secret-path`

### Alternate port

Put the alternative port in the URL like so:

`sshoq -i ~/.ssh/id_rsa username@my-server.example.org:8443/my-secret-path`

### Agent-based private key authentication
The SSHOQ client works with the OpenSSH agent and uses the classical `SSH_AUTH_SOCK` environment variable to
communicate with this agent. Similarly to OpenSSH, SSHOQ will list the keys provided by the SSH agent
and connect using the first key listen by the agent by default.
If you want to specify a specific key to use with the agent, you can either specify the private key
directly with the `-i` argument like above, or specify the corresponding public key using the
`-pubkey-for-agent` argument. This allows you to authenticate in situations where only the agent has
a direct access to the private key but you only have access to the public key.

### Password-based authentication
While discouraged, you can connect to your server using passwords (if explicitly enabled on the `sshoq-server`)
with the following command:

      sshoq -use-password username@my-server.example.org/my-secret-path

### Pinning a server certificate (`-host-hash`)

SSHOQ has no host keys: what authenticates a server is its X.509 certificate. A self-signed
certificate is trusted the way OpenSSH trusts an unknown host key, by asking the first time and
remembering it in `~/.ssh3/known_hosts` afterwards. To decide that question in advance instead of
answering it in front of a terminal — or to make a certificate which changed an error rather than a
prompt — pin the server with its **host hash**:

      sshoq -host-hash "SHA256 n4dQLnmp0xyyQ8DWnBXpB7yFjor7QNeX7b2b0nH+BJA=" username@my-server.example.org/my-secret-path

The host hash is the base64-encoded SHA-256 of the server certificate, which is the fingerprint the
client shows when it asks about an unknown certificate. The server prints it when it starts, on its
terminal and in its log file, so that it can be copied to the hosts which use it:

```
Server started, listening on [::]:443/sshoq-server
Server host hash: SHA256 n4dQLnmp0xyyQ8DWnBXpB7yFjor7QNeX7b2b0nH+BJA= (clients can pin this certificate with -host-hash "SHA256 ...", or with the HostHash directive in ~/.ssh/config)
```

With a pinned host hash:

- a certificate with that hash is trusted, without any `(yes/no)` prompt, and is added to
  `~/.ssh3/known_hosts` if that hash is not already in it;
- a certificate with any other hash ends the connection with an error, since a certificate which is
  not the one you pinned is what a machine-in-the-middle attack looks like; the error gives the hash
  the server presents, so that you can update `-host-hash` (or `HostHash`) if the certificate really
  did change;
- nothing else changes: a certificate a public CA signed is verified as usual, and the pin is checked
  on top of that verification.

The same pin can be given per host with the `HostHash` directive of `~/.ssh/config`; the `-host-hash`
argument wins over it, since it is typed for this very connection. As any SSHOQ-only directive, add
it to the `IgnoreUnknown` line of your `~/.ssh/config` so that OpenSSH keeps ignoring it quietly.

### Config-based session establishment
`sshoq` parses your OpenSSH config. It handles the `Hostname`, `User`, `Port`, `IdentityFile`, `ForwardAgent`, `SetEnv` and `SendEnv` OpenSSH options.
It also adds new option only used by SSHOQ, such as `URLPath`, `UDPProxyJump` or `HostHash`. `URLPath` allows you to omit the secret URL path in your
SSHOQ command. `UDPProxyJump` allows you to perform SSHOQ (#proxy-jump)[Proxy Jump] and has the same meaning as the `-proxy-jump` command-line argument.
`HostHash` pins the server certificate, and has the same meaning as the `-host-hash` command-line argument, see
[pinning a server certificate](#pinning-a-server-certificate--host-hash).

The `SetEnv` and `SendEnv` directives are supported as well:

```sh
  SetEnv EDITOR=vim # set the EDITOR environment variable on the server
  SendEnv EDITOR # send the value of the local EDITOR environment variable to the server
```

The `SetEnv` directive sets the environment variable `EDITOR` to `vim` in the environment of the processes running on the server,
while `SendEnv` sends the value of the local `EDITOR` environment variable (if it is set) to the server. This allows for
instance to propagate your `SSH_AUTH_SOCK` or `GPG_AGENT_INFO` so that forwarded agents and GnuPG sockets work on the remote host.
Like OpenSSH, variables that are not set locally are silently ignored for `SendEnv`.

Let's say you have the following lines in your OpenSSH config located in `~/.ssh/config` :
```
IgnoreUnknown URLPath,HostHash
Host my-server
  HostName 192.0.2.0
  User username
  IdentityFile ~/.ssh/id_rsa
  URLPath /my-secret-path
  HostHash SHA256 n4dQLnmp0xyyQ8DWnBXpB7yFjor7QNeX7b2b0nH+BJA=
  SetEnv EDITOR=vim
  SendEnv SSH_AUTH_SOCK
```

The value of `HostHash` is the one the server prints when it starts. As with the other directives,
the first matching value wins, so a `Host` block can pin one server differently from `Host *`.

Similarly to what OpenSSH does, the following `sshoq` command will connect you to the SSHOQ server running on 192.0.2.0 on UDP port 443 using public key authentication with the private key located in `.ssh/id_rsa` :

      sshoq my-server/my-secret-path

If you do not want a config-based utilization of SSHOQ, you can read the sections below to see how to use the CLI parameters of `sshoq`.

### OpenID Connect authentication (still experimental)
This feature allows you to connect using an external identity provider such as the one
of your company or any other provider that implements the OpenID Connect standard, such as Google Identity,
Github or Microsoft Entra. The authentication flow is illustrated in the GIF below.

<div align="center">
<img src="resources/figures/ssh3_oidc.gif" width=75%>

*Secure connection without private key using a Google account.*
</div>

The way it connects to your identity provider is configured in a file named `~/.ssh3/oidc_config.json`.
Below is an example `config.json` file for use with a Google account. This configuration file is an array
and can contain several identity providers configurations.
```json
[
    {
        "issuer_url": "https://accounts.google.com",
        "client_id": "<your_client_id>",
        "client_secret": "<your_client_secret>"
    }
]
```
This might change in the future, but currently, to make this feature work with your Google account, you will need to setup a new experimental application in your Google Cloud console and add your email as authorized users.
This will provide you with a `client_id` and a `client_secret` that you can then set in your `~/.ssh3/oidc_config.json`. On the server side, you just have to add the following line in your `~/.ssh3/authorized_identities`:

```
oidc <client_id> https://accounts.google.com <email>
```
We currently consider removing the need of setting the client_id in the `authorized_identities` file in the future.

### Proxy jump
It is often the case that some SSH hosts can only be accessed through a gateway. SSHOQ allows you to perform a Proxy Jump similarly to what is proposed by OpenSSH.
You can connect from A to C using B as a gateway/proxy. B and C must both be running a valid SSHOQ server. This works by establishing UDP port forwarding on B to forward QUIC packets from A to C.
The connection from A to C is therefore fully end-to-end and B cannot decrypt or alter the SSHOQ traffic between A and C.

Example syntax where gateway is the jump host and 10.0.0.2 is the final destination:

`sshoq  -i ~/.ssh/id_rsa -proxy-jump user@gateway:443/sshoq-server root@10.0.0.2:4433/secret`



### File Sharing (experimental)

SFTP is implemented natively within the server and is enabled by default. To disable SFTP mode on the server, use `sshoq-server -disable-sftp`

To use sftp mode on the client, run this to drop into a SFTP shell:

`sshoq -sftp user@host`

Type `help` in the `sftp>` prompt to see what commands are available.

The session starts in the remote user's home directory. Append the directory to
start in after `%` - the same separator `-scp` uses, since `:` is already used
for the port - and the `sftp>` prompt opens there directly:

`sshoq -sftp user@host%/tmp`

The start directory is resolved like a `cd` issued from the remote home
directory: `%/tmp` is absolute, `%projects` and `%~/projects` both point into
the remote user's home, and nothing after the `%` (`user@host%`) explicitly
asks for the home directory. If the directory cannot be entered, the session
fails instead of dropping in the home directory, so uploads never land somewhere
other than what was asked for.

A leading `~` or `~/` in a path expands to the user's home directory, for
every SFTP command: the *remote* user's home for remote arguments (`ls`,
`mkdir`, `rm`, `rmdir`, the `get` source and `put` target) and the *local*
user's home for local arguments (`lcd`, `lls`, the `get` target and `put`
source). For example, `ls ~` lists the remote user's home and `lls ~` lists
the local client user's home.

Symbolic links are followed by default, both directions: `get` resolves
server-side links (the server reports each link, the client follows it) and
`put` resolves client-side links, including inside recursive transfers. Pass
`-no-follow-symlinks` to disable this on the client: `get` then refuses to
download a server-side symlink and `put` refuses to upload a client-side
symlink.

For non-interactive, scp-style copy, use `-scp`. Since `:` is already used for the port designation in the connection URL, the remote path is separated from the sshoq server URL with `%`. Add `-r` to copy directories recursively:

Upload a local file to a remote path:

`sshoq -scp localfile user@remote:443/sshoq-server%/tmp/remotefile`

With no remote path at all (nothing after the `%`), the copy targets the remote
user's home directory, like OpenSSH's `host:`:

`sshoq -scp localfile user@remote:443/sshoq-server%`

is the same as `...%/` and as `...%~`: the file is copied to
`~/localfile` on the server. `~` and `~/subdir` also work as remote path
prefixes, and a remote path without any prefix is relative to the home
directory:

`sshoq -scp -r ./localfolder user@remote:443/sshoq-server%~`

Upload a local folder recursively to the remote host:

`sshoq -scp -r ./localfolder user@remote:443/sshoq-server%/tmp/`

Download a remote file to the local directory:

`sshoq -scp user@remote:443/sshoq-server%.ssh/authorized_keys .`

Download a remote folder recursively to the local directory:

`sshoq -scp -r user@remote:443/sshoq-server%/etc/nginx .`

Both arguments can be remote, in which case the copy goes from the first host to
the second one:

`sshoq -scp user@server1:443/sshoq-server%data.csv user@server2:4433/sshoq-server%backup/data.csv`

The client keeps one connection to each host and streams the data through itself,
like OpenSSH's `scp -3`: neither host is asked to reach the other one, and each
only ever serves its own filesystem with the privileges of the user authenticated
on it. Both hosts are therefore authenticated separately, so a copy needs
credentials for each, and the data travels through the machine the client runs
on.

Each side resolves the home-directory forms of its own argument, so ending the
second argument with `%` copies into the home directory of the user on
`server2`. A directory needs `-r` as usual, and a symbolic link is read on the
host it lives on and copied as the file it points at (a link to a directory
inside a copied tree is reported and skipped, so a link pointing back up the tree
cannot make the copy never end). Copying a file onto itself is refused, since the
destination is opened truncated. `-proxy-jump` is not supported with two remote
arguments: only one of the two hosts could be reached through the jump host, so
the copy is refused instead of silently dialling the other one directly.

### Local port forwarding

As a SSH compatibility shortcut, `-L` is the same as `-forward-tcp`

Suppose you have a HTTP server on localhost port 3000 on the remote host, and wants to forward that locally to port 8080 so that you can access it via your browser. Do this with:

`sshoq -forward-tcp 8080@127.0.0.1@3000 user@example.com/secret-path`

Similarly, to forward a UDP port (5353) from the remote host to local port 8053, but via IPv6 (::1, no `[]` brackets needed)

`sshoq -forward-udp 8053@::1@5353 user@example.com/secret-path`

If you want to forward a local network port from the internal network of the target host (like a router interface), try this:

`sshoq -forward-tcp 8080@192.168.1.1@80 user@example.com/secret-path`

### Reverse port forwarding

As a SSH compatibility shortcut, `-R` is the same as `-reverse-tcp`

You can also now perform reverse port forwading to forward a port from localhost to the remote host.

For example, if you want to forward localhost port 3000 to the remote host on port 8080, do this:

`sshoq -reverse-tcp 8080@127.0.0.1@3000 user@example.com/secret-path`

Similarly for UDP:

`sshoq -reverse-udp 8080@127.0.0.1@3000 user@example.com/secret-path`

Warning: Reverse UDP port forwarding is not well tested and may not be working fully.

### Multiple port forwardings

Like OpenSSH, all forwarding flags (`-L`, `-R`, `-forward-tcp`, `-forward-udp`, `-reverse-tcp`, `-reverse-udp`) can be repeated any number of times and combined freely, including a mix of TCP and UDP and of local and reverse forwardings:

`sshoq -L 8080@127.0.0.1@3000 -L 8443@127.0.0.1@443 -R 2222@127.0.0.1@22 -forward-udp 8053@127.0.0.1@5353 -reverse-udp 8888@127.0.0.1@53 user@example.com/secret-path`

### Agent forwarding

As in OpenSSH, `-A` forwards your local SSH agent to the remote host, so that the programs running on the
remote host can use the keys kept in your local agent (this is what you want to `git push` or to ssh from the
remote host to another machine):

`sshoq -A user@example.com/secret-path`

`-A` is a shortcut for the pre-existing `-forward-agent` flag; both do exactly the same thing and can be
combined freely.

As in OpenSSH, agent forwarding can also be enabled from `~/.ssh/config` with the `ForwardAgent` directive,
so that you do not have to pass `-A` on every command line:

```
Host my-server
  ForwardAgent yes
```

The flags always win over the config, since they can only turn forwarding on.

The forwarded agent is the one your local `SSH_AUTH_SOCK` points to: `sshoq` connects to that socket and
relays the requests coming from the remote host to it. The server creates a fresh agent socket for the
session and exports it as `SSH_AUTH_SOCK` to the processes it starts, so nothing has to be configured on the
remote host. If `SSH_AUTH_SOCK` is not set locally, there is no agent to forward and `sshoq` warns about it.

Mind that agent forwarding gives the remote host (and every process running on it with your user) access to
your keys: only use it on hosts you trust.

## SSHOQ is still experimental
While SSHOQ shows promise for faster session establishment, it is still at an early proof-of-concept stage. As with any new complex protocol, **expert cryptographic review over an extended timeframe is required before reasonable security conclusions can be made**.

We are developing SSHOQ as an open source project to facilitate community feedback and analysis. However, we **cannot yet endorse its appropriateness for production systems** without further peer review. Please collaborate with us if you have relevant expertise!




