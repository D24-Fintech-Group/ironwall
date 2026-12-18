# Publishing

For maintainers: putting the project on GitHub, publishing it to npm, and releasing later versions.

## Once: point the project at your repository

The repository address in `package.json` and in the documentation is a placeholder.

```sh
node scripts/set-repo.js <your-github-user-or-org>
```

`npm publish` refuses to run while the placeholder is there.

## Once: check that the name is free on npm

```sh
npm view ironwall name
```

An error with code `E404` means the name is free. If it prints a name, somebody owns it. npm also
refuses names that differ from an existing package only by punctuation. In either case publish
under your own scope, which is always available to you:

```sh
node scripts/set-repo.js <your-github-user-or-org> --scope @your-npm-scope
```

The package is then installed as `npm install @your-npm-scope/ironwall` and loaded with
`require('@your-npm-scope/ironwall')`. The script rewrites those lines in the documentation, the
examples and the type tests. The command keeps its name, `ironwall`.

## Once: install the development tools and commit the lockfile

```sh
npm install
npm test
npm run test:types
```

`npm install` fetches three development tools (`ws`, `typescript`, `@types/node`) and writes
`package-lock.json`. Commit that file: CI installs exactly what it records. The published package
has no dependencies either way.

## Put it on GitHub

Create an empty public repository named `ironwall` on github.com (no README, no licence: they are
already here), then:

```sh
git init -b main
git add .
git commit -m "ironwall 1.0.0"
git remote add origin https://github.com/D24-Fintech-Group/ironwall.git
git push -u origin main
```

With the GitHub command line the first and last steps are one command:
`gh repo create <your-github-user-or-org>/ironwall --public --source=. --push`.

Repository settings worth switching on right away:

- Security: private vulnerability reporting (SECURITY.md points reporters to it), Dependabot
  alerts, secret scanning with push protection.
- Branches: protect `main`; require the CI checks to pass before merging.
- Actions: keep the default read-only workflow token.

The first push runs CI on Node.js 22, 24 and 26, and on 20 as an allowed failure. This version was
tested on 22 and 24 only, so look at the other two results.

## First release to npm

The first version has to be published from your machine, because npm can only link a package to
a GitHub workflow once the package exists.

```sh
npm pack --dry-run           # the list of files that will be published; no tests, no examples
npm login                    # an account with two-factor authentication
npm publish --access public
```

Then check what users get:

```sh
npm view ironwall
mkdir /tmp/try && cd /tmp/try && npm init -y && npm install ironwall && npx ironwall doctor
```

## Later releases: from GitHub, without a token

npm's trusted publishing lets one named workflow of one repository publish the package. No npm
token is stored anywhere, and every release carries a provenance statement that links it to the
commit it was built from.

One-time setup:

1. On npmjs.com open the package, then Settings, then Trusted Publisher, and choose GitHub Actions.
   Enter your GitHub user or organisation, the repository `ironwall`, the workflow file
   `publish.yml` and the environment `npm`.
2. On GitHub, under Settings, Environments, create an environment named `npm`. Add yourself as a
   required reviewer if a release should wait for a click.
3. Back on npmjs.com, under the package's publishing access, choose to require two-factor
   authentication and disallow tokens. From then on only you (interactively) and that workflow
   can publish.

Each release. `main` is protected, so the commits go up on a branch and arrive through a pull
request; the tag may be pushed straight away, because nothing is published until the GitHub
release exists.

```sh
# 1. describe the release in CHANGELOG.md under a new "## x.y.z" heading
npm version minor --no-git-tag-version   # or patch, or major: package.json and package-lock.json
git switch -c release/1.3.0
git commit -am "ironwall 1.3.0: <the one line of the release>"
git tag -a v1.3.0 -m "ironwall 1.3.0"
git push --follow-tags -u origin release/1.3.0
gh pr create --fill && gh pr merge --merge        # or merge it in the web interface
gh release create v1.3.0 --title v1.3.0 --notes "See CHANGELOG.md"
```

`npm version minor` on its own commits and tags in one step, which a protected `main` refuses:
the two-step form above is the same thing with the branch in between. The tag has to name the
commit the release is built from, so tag the branch commit, not the merge.

Publishing the GitHub release starts `.github/workflows/publish.yml`. It checks that the tag
matches `package.json`, runs the tests and the type check, and publishes. Trusted publishing needs
npm 11.5.1 or later and Node.js 22.14 or later; the workflow uses Node.js 24 and updates npm.
Provenance requires the repository to be public.

## Keeping it current

A security package ages faster than most. Things that need a human every so often:

| What | Where | When |
| --- | --- | --- |
| Node.js versions that `ironwall doctor` treats as current | `NODE_BASELINE` in `lib/doctor.js` | after every Node.js security release |
| Cloudflare address ranges | `CLOUDFLARE_RANGES` in `lib/ip.js` | when the published lists change |
| Scanner paths, attack-tool and AI-crawler user agents | `lib/scanner.js` | a few times a year |
| Rules for new attack techniques | `lib/rules/` | as they are published |

Rules for changing rules are in [CONTRIBUTING.md](../CONTRIBUTING.md). The important one: a
held-out corpus that has been used to adjust a rule is no longer held out. Record its numbers as
a regression check and write a new one before quoting a detection rate.
