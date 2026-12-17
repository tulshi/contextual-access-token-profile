<!-- regenerate: off -->

# Contextual Access Token Profile

This is the working area for the individual Internet-Draft, "Contextual
Access Token Profile".

* [Editor's Copy (HTML)](https://tulshi.github.io/contextual-access-token-profile/draft-tulshi-oauth-contextual-access-token-profile.html)
* [Editor's Copy (plain text)](https://tulshi.github.io/contextual-access-token-profile/draft-tulshi-oauth-contextual-access-token-profile.txt)
* [Datatracker page](https://datatracker.ietf.org/doc/draft-tulshi-oauth-contextual-access-token-profile/)
* [Previous name: draft-tulshi-oauth-transactional-access-tokens](https://datatracker.ietf.org/doc/draft-tulshi-oauth-transactional-access-tokens/)
  (versions -00 and -01 were published under this name)

## About the Draft

OAuth 2.0 access tokens are typically scoped to a session rather than to
a transaction. They convey what a client may do (via `scope`), but not
why, in what transaction, or under what context.

This draft defines **Contextual Access Tokens (CATs)**: a profile of JWT
access tokens ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)) in
which each token:

* carries a transaction identifier (`txn`) and authorization
  server-granted transaction context, conveyed using Rich Authorization
  Requests ([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396));
* has a very short lifetime and is audienced to a single resource
  server; and
* is issued only after the authorization server evaluates policy for
  that specific transaction.

CATs align with the claims and semantics of
[OAuth Transaction Tokens](https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/),
so that transaction context can flow from the authorization server to a
resource server and onward into that resource server's trust domain.

A primary use case is task-scoped authorization of AI agents, where the
authorization server makes a fresh policy decision for each transaction
rather than granting durable session-wide access.

## Contributing

Open an [issue](https://github.com/tulshi/contextual-access-token-profile/issues)
or pull request in this repository. Discussion of the draft is welcome on
the [OAuth WG mailing list](https://mailarchive.ietf.org/arch/browse/oauth/).

## Building the Draft

Formatted text and HTML versions of the draft can be built using `make`:

```sh
$ make
```

This requires that you have the necessary software installed. See
[the instructions](https://github.com/martinthomson/i-d-template/blob/main/doc/SETUP.md).
