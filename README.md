# Password Strength and Policy Auditor

A Python program that evaluates password strength using security engineering principles.

Run `python password_auditor.py` to open the Password Auditor window. Choose the
strongest generated password, a memorable password, or enter your own. The strongest
option uses two words with random characters inserted and a 16-character suffix,
targeting 140 bits of entropy. Non-empty passwords below 80 bits offer an enhancement
that preserves 75% of the password and adds random characters until the estimate
reaches at least 80 bits (and 30% higher when that requires more). The memorable
option offers more-memorable, balanced, and less-memorable styles. Each uses two
capitalized words, two symbols, and between one and three number-for-letter
substitutions, with a length between 13 and 18 characters. Strength estimates vary by
style; the bar uses a 65-bit target, though estimates may fall short. Results show the
entropy estimate and which password checks pass.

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
