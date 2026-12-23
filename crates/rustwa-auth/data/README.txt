common-passwords.bin
====================

Offline list used by the password policy. It is the sorted concatenation of the first 8 bytes of
SHA-256(password) for commonly used passwords, lowercased:

- the 10,000 most common passwords with 5 to 11 characters
- the 25,000 most common passwords with 12 to 64 characters

Hashes are stored instead of text only to keep offensive words and secret-scanner noise out of
the repository. The list is public and is not a secret.

Source: "xato-net-10-million-passwords-1000000.txt" from SecLists
(https://github.com/danielmiessler/SecLists), MIT License, Copyright (c) 2018 Daniel Miessler.

To regenerate: read the source in order, trim and lowercase each line, drop duplicates and lines
over 64 characters, take the first N of each length class above, hash, truncate, sort, concatenate.
