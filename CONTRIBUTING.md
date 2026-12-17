# Contributing to CloneForge

CloneForge is owned and maintained by **A.R.J**. Contributions are welcome
in the form of bug reports, compatibility reports, and suggestions. Code
changes are accepted only by prior agreement with A.R.J, because CloneForge
is distributed under the proprietary [A.R.J license](LICENSE), not an
open-source license.

## Clean-room rule

CloneForge is an original, clean-room product. Do not submit code, text,
artwork, names, or designs copied from any other product, website, or
repository. Everything submitted must be your own original work, in English,
and free of third-party branding. Submissions that copy existing products
will be rejected.

## Reporting a bug

A useful report includes:

- CloneForge version and the SHA-256 of the APK you installed, if known.
- Android version, device model, and whether a work profile is in use.
- What you did, step by step, what you expected, and what happened instead.
- For a failed clone: the source app's package name and version, whether it
  is a split install, and the exact error CloneForge or Android showed.
- Screenshots or screen recordings in English where they help.

Never include passwords, tokens, signing keys, wallet details, or other
secrets in a report. Never attach another publisher's APK files.

## Compatibility reports

Reports that a specific app clones successfully, fails to install, or runs
but refuses sign-in are especially valuable. State the app name, package
name, version, and the observed result so the compatibility guidance in
[GUIDE.md](GUIDE.md) can be improved.

## Contributor credit

Verified bug reporters may opt in to be credited by name and GitHub profile
in [CONTRIBUTORS.md](CONTRIBUTORS.md). Credit is added only after the report
is verified and the reporter consents. Credit does not transfer ownership;
A.R.J remains the sole owner of CloneForge.

## Standards for accepted work

- English everywhere: interface text, documentation, comments, and commit
  messages.
- No new permissions without a documented reason; CloneForge must never gain
  an Internet permission.
- Every claimed feature must be visibly integrated and usable in the app —
  no placeholders.
- Heavy testing before release, including realistic-use simulation, small
  screens, large fonts, and long labels without overflow.
- Record bugs found, tests run, and lessons learned so they can be reused.
