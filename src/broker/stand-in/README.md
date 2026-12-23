# Stand-in answers for `broker try`

`secretless-ai broker try` runs one grant against two local stand-ins: a
token endpoint and an API. The token endpoint answers from the file here. It
speaks the form of OAuth 2.0 Token Exchange (RFC 8693), the form the broker's
Exchange provider sends and reads, and nothing else.

| File | Holds |
|---|---|
| `answers/exchange.json` | one success and one refusal, each with a placeholder where a token would be |

The answers are documented examples, written from RFC 8693 §2.2.1 and §2.2.2
and RFC 6749 §5.2. They are not recordings from a live identity provider, and
nothing here was checked against one. The file's `about` field says so, and
`broker try` prints the same on every run.

This file is compiled into `dist`, because `broker try` reads it when it runs.

## Why the token is withheld

The success answer holds `{{issued:access_token}}` where a token would be,
and no other answer holds a token. On each run the stand-in puts a fresh
random value there, hands it to the broker, and has the stand-in API accept
that value and no other. So the file holds no token, and the value the run
uses exists only while the run does.

`../try.test.ts` puts a marker value in a copy of these answers and checks
that the marker reaches no output and no file the run leaves behind.

## Changing an answer

1. Keep the member names RFC 8693 gives a success answer, or RFC 6749 §5.2
   gives an error answer. Add no member a provider adds on its own.
2. Keep `{{issued:access_token}}` as the only value of `access_token`. Do not
   write a token here, real or made up.
3. Name no vendor, and copy no answer from a provider's own documentation or
   logs: an answer here is an example of the standard's form.
4. Run `try.test.ts`.
