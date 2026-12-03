# Password Strength and Policy Auditor

A Python program that evaluates password strength using security engineering principles.

Run `python password_auditor.py` to open the Password Auditor window. Choose the
strongest generated password, a memorable password, or enter your own. The strongest
option uses two words with random characters inserted and a 16-character suffix,
targeting 140 bits of entropy. Non-empty passwords below 80 bits offer an enhancement
that keeps the original characters except for at most one substitution, and inserts
no more than two random characters per enhancement. It aims for at least 80 bits (or
30% more when that requires more); if the two-character limit prevents that, it reports
the achieved estimate, and it can be run again if the result remains below 80 bits.
The memorable option offers more-memorable, balanced, and less-memorable styles. Each
uses two capitalized words, two symbols, and between one and three number-for-letter
substitutions, with a length between 15 and 20 characters. Lengths are randomized
without repeats until all six lengths have been used. Strength estimates vary by style;
the bar uses a 65-bit target, though estimates may fall short. Results show the entropy
estimate and which password checks pass.

The GUI's separate sample-chart window generates 1,000,000 passwords for each
generated option and shows mean estimated entropy, the observed range, and policy-check
pass rates, with progress reporting and cancellation by closing the window. This
analysis is local only: it does not contact a breach-checking website or verify
passwords against a breach database.

The separate synthetic-enhancement analysis applies the same enhancement algorithm
to one million locally generated lowercase strings with optional digit suffixes. It
charts average entropy before and after enhancement, the estimated improvement, and
the share reaching the 80-bit target. It does not download, load, or transform real
breached passwords.

The auditor estimates entered-password entropy using
`password length × log2(character pool size)`. For generated passwords, it reports
entropy from the actual word, insertion-position, and random-character choices. The
strong generated password meets the 140-bit target. Estimates for manually entered
passwords do not detect common patterns or breached passwords and can overstate
real-world strength.

Planned Features:
- Password strength analysis
- Detection of common password patterns
- Password improvement suggestions

Authors: Dallas Hanson-Richart, Colin Barrett, Veronica Brynczka
