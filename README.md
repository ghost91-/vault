# Secret Vault

Personal break-glass store. Each `.age` file holds one account's secret,
encrypted with age; opening the files needs age 1.4 or newer. Entry
filenames are the first 16 characters of `sha256(account name)`.

Every `.age` file in this repository is ciphertext. The key material is
not in the repository, and never will be.

## Mirrors

- https://git.f3l.de/saluu/vault
- https://github.com/ghost91-/vault
