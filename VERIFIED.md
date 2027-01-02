# Verified deploys of the ic-git canister

Human-readable companion to `verified.json` (the machine-readable record that
`tools/check-module-hash.sh` and the scheduled watch read). How to reproduce
any row yourself: REPRODUCIBLE_BUILD.md. What a row does and does not prove:
the "Residual assumptions" and "Trusting trust" sections of the same file.

This repository's history begins on 2026-12-31, with the tree as it stood
after v0.3.30 and the work since. Every row up to and including v0.3.30
names a commit of the history before it, which was published under
Apache-2.0 and is not part of this repository: such a row says what ran
and what it hashed to, and cannot be rebuilt from here. Rows from v0.4.0
on name commits of this history. The same holds for the commits named
in docs/EXTENSION.md's and docs/LOADER.md's tables, and for pull request
numbers up to #340 anywhere in these files.

Canister: `umobs-yiaaa-aaaab-agyrq-cai`. Controller since 2026-12-09: the
governor `kdnwp-tqaaa-aaaab-ahhaa-cai` alone, in place of
`egbya-oiaaa-aaaab-ahgaq-cai`, its governor from 2026-11-29, and
`7kkwl-baaaa-aaaab-ag6rq-cai` from 2026-10-14 (below, the two sections
"The governor handover" and "The governor"). Since the cut of 2026-11-16
(docs/CANISTER_SPLIT.md, step 16) it runs the authority build: the
registry's publisher, the accounts, votes and deploys, and a redirect
for the old site and remote URLs. The git canister
`34koz-jyaaa-aaaab-ahejq-cai`, controlled since 2026-12-09 by its own
governor `b53er-iyaaa-aaaab-ahg7q-cai` alone (`eba6u-dqaaa-aaaab-ahgaa-cai`
from 2026-11-29, `3hps4-taaaa-aaaab-ahela-cai` from 2026-11-16), holds the objects and serves every site; it has its
own table and section below ("The git canister"), and `verified.json`
records it under `git_canister`.

| Date | Commit | Tag | Module hash (sha256 of the wasm) | On-chain match | Independent rebuilds |
|---|---|---|---|---|---|
| 2026-09-01 | `80bcb4a` | `v0.1.0` | `662990224e41ce296030ce04cb085055b15f2e1abe95b58892f1a93dd65aaec6` | MATCH, 2026-09-01 | deployer (pinned container, macOS arm64 host under Rosetta) |
| 2026-09-01 | `0707147` | `v0.1.1` | `a7156c6dc5eaa03adf9fd1a691550ac702b8adf2bcf8bb7f4d27e2651c601557` | MATCH, 2026-09-01 | deployer (pinned container, two fresh VMs agreed); GitHub Actions amd64 runner, [run 33563166779](https://github.com/DrJesseGlass/ic-git/actions/runs/33563166779), MATCH |
| 2026-09-01 | `2dd941d` | `v0.1.2` | `268c18bbfeb0cda616a55fcd500e62fcfc267c77aa8f297ad046d69108718d8f` | MATCH, 2026-09-01 | deployer (pinned container) |
| 2026-09-02 | `9cdc58c` | `v0.2.0` | `278ebec09bc4d353da718a2751ce01dd74bb44804d1f99abf72b0e08d4b3541a` (gz) | MATCH, 2026-09-02 | deployer (pinned container); GitHub Actions amd64 runner, [run 33653643555](https://github.com/DrJesseGlass/ic-git/actions/runs/33653643555), MATCH |
| 2026-09-22 | `bcd6f9b` | `v0.2.1` | `29e5ba3aa7e2dc0c62519c5a9e7e609bf72493971947e565e68daf3d43d29c1a` (gz) | MATCH, 2026-09-22 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 35805482289](https://github.com/DrJesseGlass/ic-git/actions/runs/35805482289), identical hash |
| 2026-09-24 to 26 | `5b2b55f` | `v0.2.2` | `f13ff2226676f02cffe3906f641a63e6df0806ef25c093ae159444aeb278cca1` (gz) | MATCH, 2026-09-26 (recorded late) | GitHub Actions amd64 runner, [run 36039724742](https://github.com/DrJesseGlass/ic-git/actions/runs/36039724742), identical hash; deployer (pinned container, macOS arm64 host under emulation), MATCH |
| 2026-09-26 | `07fd244` | `v0.3.0` | `3afcac754d55c6747abda09568412517602710eb91e68a2ac3c7937e4f76db03` (gz) | MATCH, 2026-09-26 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 36220841774](https://github.com/DrJesseGlass/ic-git/actions/runs/36220841774), identical hash |
| 2026-09-28 | `0d1d466` | `v0.3.1` | `5f283447bc72c028dd7e2feb51f9edd91e4b1861e1979cb161e8e4f6a1d7ad32` (gz) | MATCH, 2026-09-28 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 36506401506](https://github.com/DrJesseGlass/ic-git/actions/runs/36506401506), identical hash |
| 2026-10-03 | `dcb4aa7` | `v0.3.2` | `1efa766581c2ed9d83025f5008b7cd32c3fb86887c5f0b3c4ca74139eac90f92` (gz) | MATCH, 2026-10-03 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 37075637669](https://github.com/DrJesseGlass/ic-git/actions/runs/37075637669), identical hash |
| 2026-10-06 | `e48ebdb` | `v0.3.3` | `2bfd212775e572b82ff35997309f2753a273cff114035bc015d14d0841ddcec3` (gz) | MATCH, 2026-10-06 | deployer (pinned container, macOS arm64 host under emulation, built twice); GitHub Actions amd64 runner, [run 37478919057](https://github.com/DrJesseGlass/ic-git/actions/runs/37478919057), identical hash |
| 2026-10-07 | `db8f2bd` | `v0.3.4` | `e25610892fe279e4355d47c16cc1e03cd27732dad8187565e2eb1c36de5b9bad` (gz) | MATCH, 2026-10-07 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 37653678100](https://github.com/DrJesseGlass/ic-git/actions/runs/37653678100), identical hash |
| 2026-10-08 | `a23ee31` | `v0.3.5` | `30e76748ddb1487e41ca2718c30aa469c2ffa35f21f4c1936e67509771066d6a` (gz) | MATCH, 2026-10-08 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 37803652956](https://github.com/DrJesseGlass/ic-git/actions/runs/37803652956), identical hash |
| 2026-10-10 | `018bf4d` | `v0.3.6` | `eb61f0e10be0b93c1f4162cf040c6dcc69ed1248ac940fc35b89c008ec9762a2` (gz) | MATCH, 2026-10-10 | deployer (pinned container, macOS arm64 host under emulation, at the branch head, same ic-git crate); GitHub Actions amd64 runner, [run 38019976528](https://github.com/DrJesseGlass/ic-git/actions/runs/38019976528), identical hash |
| 2026-10-27 | `73ffa5b` | `v0.3.7` | `72e21a4867f671ca6ee1ab3ab6f31f0694e2a75270aa11faf317a1e6c9dbea95` (gz) | MATCH, 2026-10-27 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 40427156571](https://github.com/DrJesseGlass/ic-git/actions/runs/40427156571), identical hash; installed by governor proposal 4 |
| 2026-11-12 | `2469a17` | `v0.3.8` | `375c7ed6b342ce30ca8e559bed8c111764b1f853edb688b5f08f42d9759fc8f9` (gz) | MATCH, 2026-11-12 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 43281752572](https://github.com/DrJesseGlass/ic-git/actions/runs/43281752572), identical hash; installed by governor proposal 5, record published by proposal 6 |
| 2026-11-16 | `5c5c88e` | `v0.3.10` | `1e9ce2a185f3fa8366bfec8cd5146aa2daf5e9657ce7874c4492bfa4a02d8e57` (gz, the authority build) | MATCH, 2026-11-16 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 43906147760](https://github.com/DrJesseGlass/ic-git/actions/runs/43906147760), identical hash; installed by governor proposal 8 at the cut, after proposal 7's combined build `b6868caa...d45b` (unrecorded on chain, an hour) |
| 2026-11-16 | `ef7722f` | `v0.3.11` | `f90c5c03faf3877b7bf73329a0ab3f207bfbf9aecbef6bed94c103c5e2127225` (gz) | MATCH, 2026-11-16 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 43924565432](https://github.com/DrJesseGlass/ic-git/actions/runs/43924565432), identical hash; installed by governor proposal 9 |
| 2026-11-22 | `cd03f5c` | `v0.3.16` | `f41c5716eb2d9a7547deb4c31b81e21b72cb6e319313e5bbd302ba097ed119b7` (gz) | MATCH, 2026-11-22 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 45063265055](https://github.com/DrJesseGlass/ic-git/actions/runs/45063265055), identical hash; installed by governor proposal 10 |
| 2026-11-29 | `26ecced` | `v0.3.17` | `d88726c337f08e50691fe55dc3961a0053349790c0ccd125faaab15a5346480c` (gz) | MATCH, 2026-11-29 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 46302078459](https://github.com/DrJesseGlass/ic-git/actions/runs/46302078459), identical hash; installed by governor proposal 11 |
| 2026-12-02 | `ed1b9af` | `v0.3.19` | `b17498c359ab18864f2b7415ebb344457d2fd76c53f442435cda85f5545a19e7` (gz) | MATCH, 2026-12-02 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 46753743802](https://github.com/DrJesseGlass/ic-git/actions/runs/46753743802), identical hash; installed by governor egbya's proposal 2 |
| 2026-12-03 | `6492639` | `v0.3.20` | `10c77f4bf5e13bf4d5cf87f35ce4306c7477d0c7772e81a24f1049c2dde240e5` (gz) | MATCH, 2026-12-03 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 47031479944](https://github.com/DrJesseGlass/ic-git/actions/runs/47031479944), identical hash; installed by governor egbya's proposal 3 |
| 2026-12-03 | `fdfb282` | `v0.3.21` | `9832119ee4d5cc9079a620b7f76c7bf41b40bf55d4cd434601e7f880e798a699` (gz) | MATCH, 2026-12-03 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 47146287475](https://github.com/DrJesseGlass/ic-git/actions/runs/47146287475), identical hash; installed by governor egbya's proposal 4 |
| 2026-12-04 | `6f27989` | `v0.3.22` | `29e78fc38878eb865478d8e0ed1087e4de54127aa02b9e9bd40166f19f298b84` (gz) | MATCH, 2026-12-04 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 47396735419](https://github.com/DrJesseGlass/ic-git/actions/runs/47396735419), identical hash; installed by governor egbya's proposal 5 |
| 2026-12-06 | `cabd3c9` | `v0.3.24` | `3ec25725afaee8808f94f7feaa79d6bd3195b528d22f935df499483e695c913e` (gz) | MATCH by the governor's log, recorded 2026-12-08 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 47679407953](https://github.com/DrJesseGlass/ic-git/actions/runs/47679407953), identical hash; installed by governor egbya's proposal 6 |
| 2026-12-08 | `0dda441` | `v0.3.25` | `d921a11ae972adc57febbec6a9abe2889bf82e8ae7ccc5ddba91729ab9a3c2af` (gz) | MATCH, 2026-12-08 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 48111716607](https://github.com/DrJesseGlass/ic-git/actions/runs/48111716607), identical hash; installed by governor egbya's proposal 7 |
| 2026-12-09 | `aba98c7` | `v0.3.26` | `35b9fcfe8e0afe3e3ddb51e14ad850d8d2a974cdb1be1b3971b8d5c56955487c` (gz) | MATCH, 2026-12-09 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 48345165977](https://github.com/DrJesseGlass/ic-git/actions/runs/48345165977), identical hash; installed by governor egbya's proposal 8, and again by its successor kdnwp's proposal 1 |
| 2026-12-13 | `20f52b6` | `v0.3.28` | `99b403b38ca464c3f04d16f759d94cf7c54f0467ddfd379e21c89d5b610451cb` (gz) | MATCH, 2026-12-13 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 49385027265](https://github.com/DrJesseGlass/ic-git/actions/runs/49385027265), identical hash; installed by governor kdnwp's proposal 2 |
| 2026-12-20 | `07ffc32` | `v0.3.29` | `cc4f05d2a42e89b822d0d1f4405677be39d40f4ec84a3ba342fddf5a0e9135c3` (gz) | MATCH, 2026-12-20 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 50676542936](https://github.com/attested-labs/ic-git/actions/runs/50676542936), identical hash; installed by governor kdnwp's proposal 3 |
| 2026-12-22 | `0e2b5d2` | `v0.3.30` | `ed90298973d4eac3d011d17e585d9c8fbb7cef96771b7822deb1a84517880b08` (gz) | MATCH, 2026-12-22 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 51184340161](https://github.com/attested-labs/ic-git/actions/runs/51184340161), identical hash; installed by governor kdnwp's proposal 4 |
| 2027-01-01 | `10d0729` | `v0.4.0` | `59f787a2fc1abef41481e5c92d1f31c1e866639109db217904645ba795c07dcd` (gz) | MATCH, 2027-01-01 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 53201596262](https://github.com/attested-labs/ic-git/actions/runs/53201596262), identical hash; installed by governor kdnwp's proposal 5 |

## v0.4.0, both canisters -- 2027-01-01

Both canisters from one tag, `10d0729`, the merge of #5: the first
release from this repository's history, and the first under the
PolyForm Shield License. It carries everything since v0.3.30: the fixes
of the review of 2026-12 and the deep links (pull requests #305 to
#339 of the history before this one, the canisters' share of them),
and two things made here. `reset_history` (#4): a
repo's owner sets its deploy branch to a commit that need not descend
from it, and the commits left behind are withdrawn, given to no one by
any id and taken in no push, and erased. `sweep_objects` (#5): an
operator erases every object no ref of any repo reaches, on a frozen
store (docs/TENANCY.md, under "Money", where a branch is said to move
forward only).

The pinned container built `10d0729` to `59f787a2...7dcd` (gz; raw
`09256996...c563`) for the authority, `a5c4e7d2...3725` (gz; raw
`08787f21...5f1f`) for the git canister and `3612e44e...2db8` (gz; raw
`6e67855b...f782`) for the site host module the git canister embeds.
CI built the tag on a GitHub Actions x86_64 runner ([run 53201596262](https://github.com/attested-labs/ic-git/actions/runs/53201596262)) and agreed
byte for byte on every module. The tree's governor (0.3.0) built to
`5005a15f...3d6b`, which neither governor runs. There is no combined
build: that canister was retired in 2026-12. The e2e on this tree,
with the upgrade from the modules of v0.3.30 as mainnet ran them
(`BASE_MODULES`): 726/0, one run.

The git canister went first: `reset_history` is the authority's call
to the git side, which a git canister from before does not answer. Git
governor b53er's proposal 5 (667.7 G cycles read before), two chunks,
one approval, at about 22:46 UTC; the authority, still at v0.3.30,
published `ic-git#git` (commit `10d0729`, `a5c4e7d2...3725`) in Sepolia
tx `0x24063c62...4c9a`, block 12458155, and `ic-git#site-host` (commit
`10d0729`, `3612e44e...2db8`) in tx `0xfda8adb0...89c8`, block 12458157,
and the git canister upgraded ic-vote's site host
(`jbylq-daaaa-aaaab-ahhla-cai`) to that module. `unformed_trees` then
walked the store: 4,528 objects, 1,898 trees, none not in git's form.
Then governor kdnwp's proposal 5, one approval, at about 22:49 UTC; the
new code published `ic-git#canister` (commit `10d0729`,
`59f787a2...7dcd`) in tx `0xaa7206e1...0be0`, block 12458164. After:
`dfx canister info` read both module hashes and each governor as its
canister's one controller, and ic-git.com and the site host served.

Main at `10d0729` then went to the canister's ic-git repo, on a branch
of its own, and `reset_history` set the repo's deploy branch to it: the
canister's copy of the repo begins where this repository does. It
answered 0 commits withdrawn. The repo's old tip was `0e2b5d2`, and the
repos `ic-git-extension`, `ic-git-extension-firefox` and `ic-git-loader`
stand at `4b8fb4c`, which is ahead of it, so every commit of the old
history is still one of theirs; they are withdrawn when the last of
the three is reset, and the store swept after. `ic-git#site` names
`10d0729` (tx `0x7539557d...2d29`, block 12458198; bundleHash
`e20ace34...339f`), and `tools/verify.mjs ic-git index.html` VERIFIED
at that commit.

The other three followed in the first hours of 2027-01-02 UTC, each
reset to `10d0729` by its owner and its record published at once:
`ic-git-loader#site` (tx `0x11660a0c...7c5f`, block 12458930; the
loader `4674e7bf...e8cc`), `ic-git-extension#site` (tx
`0x1ddf63b0...d85a`, block 12458984; 0.9.0, `f0260f52...0628`) and
`ic-git-extension-firefox#site` (tx `0x9cd7c349...3031`, block
12459005; 0.9.0, `de42766a...7c7f`), each VERIFIED by
`tools/verify.mjs`. The first two resets answered 0 and the last 290:
the commits of the history before this one, withdrawn and erased. The
store was then frozen and swept in one call: of 4,517 objects looked
at, 526 kept and 3,991 erased, 24,129,522 bytes, and thawed. After:
the old tips `0e2b5d2` and `4b8fb4c` answer 404 by their ids; each of
the canister's eight repos clones whole and fsck-clean (ic-git and the
three above 371 objects each, ic-vote 112); ic-git.com, the loader and
ic-vote's site host served; `tools/verify.mjs` VERIFIED for ic-git and
ic-vote.

## v0.3.30, both canisters -- 2026-12-22

Both canisters from one tag, `0e2b5d2`, the merge of #297: the highs and
mediums of the audit of 2026-12-21 (#295 to #298). Two of the four are
in the canisters. The git canister and the site host module (#296):
every command of a push is metered, and a push carries at most 500; a
pull request's walk shares one bound; upload walks and parts are held
per repo, and those not added to for five minutes give way; no tenant
file is served or certified at a site host's reserved paths; a site may
set `Strict-Transport-Security`, and a site host says
`X-Content-Type-Options: nosniff` unasked. Site host money, both
canisters (#297): the authority keeps its own record of each host, tops
up only a host on it, at most once a day, after `canister_info` shows
the git canister as its one controller, and credits a turn-off by the
cycles that arrive, up to what was paid in; the git canister has each
copy paid for by the repo's owner before it is sent. The other two were
in the console (#295) and in the core and the extensions (#298, core
1.5.0, not yet released).

The pinned container built `0e2b5d2` to `ed902989...0b08` (gz; raw
`715c93ef...a51e`) for the authority, `1930dc9d...4f29` (gz; raw
`97d17cb9...2871`) for the git canister and `e59f4f61...b4cf` (gz; raw
`6bd1f7bf...80d5`) for the site host module the git canister embeds.
CI built the tag on a GitHub Actions x86_64 runner ([run 51184340161](https://github.com/attested-labs/ic-git/actions/runs/51184340161)) and agreed
byte for byte on every module. The combined build, the rollback
artifact, built to `1140b992...0302`; the tree's governor to
`9416523c...d2b6`, which neither governor runs. The e2e on this tree,
with the upgrade from v0.3.29: combined 643/0 and split 529/0, one run
of each. On a network the split e2e left running (529/0 again, no
upgrade), Curve's and Liquity's builds were served by site hosts at
their domains: Curve 9/9, Liquity all but upstream's missing
`/earn/ybold/index.txt`.

The authority went first, the other way round from v0.3.29: the new git
side charges each copy through the authority's `charge_copy` and offers
what a turned-off host returned through `site_host_returned`, neither of
which v0.3.29 has. Governor kdnwp's proposal 4, three chunks, one
approval, at about 00:29 UTC on 2026-12-23; the new code published
`ic-git#canister` (commit `0e2b5d2`, `ed902989...0b08`) in Sepolia tx
`0x965264ee...71af`, block 12392967. Then git governor b53er's proposal
4 (730.6 G cycles read before), two chunks, one approval, at about
00:33 UTC; the authority published `ic-git#git` (commit `0e2b5d2`,
`1930dc9d...4f29`) in tx `0x9b3296bf...42bf`, block 12392984, and
`ic-git#site-host` (commit `0e2b5d2`, `e59f4f61...b4cf`) in tx
`0x44c0ce6b...5213`, block 12392986, and the git canister upgraded
ic-vote's site host (`jbylq-daaaa-aaaab-ahhla-cai`) to that module.
After: a clone of ic-git from the raw host fsck-clean (4,007 objects),
`/api/ic-git/pulls` answering, ic-git.com and the site host served, the
site host answering with nosniff, and `tools/verify.mjs` VERIFIED for
ic-git and ic-vote. At its first hourly tick, 01:29 UTC, the authority
adopted ic-vote's host onto its record, paid in 0, with no failure on
record.

Main at `0e2b5d2` then went to the canister's ic-git repo, and
`ic-git#site` names it (tx `0xbb63e3fa...a17c`, block 12393095), which
puts the console of #295 in service: `tools/verify.mjs ic-git
index.html` VERIFIED at that commit.

## v0.3.29, both canisters -- 2026-12-20

Both canisters from one tag, `07ffc32`, the merge of #286: the fifteen
SECURITY.md residuals marked fix. Nine are in the canisters. The
authority (#283): an approval withdrawn while a deploy builds stops its
install; a status, a queued job or a day's count only for a repo it
created; a staged reply from the git side held to
`wire::MAX_STAGED_BYTES` before any piece is asked for; a branch name a
feed entry quotes held to what a ref could be; a site record held to the
site root it set (a root set before this release is taken from the
first site record after it); a fee cap that would overflow refused. The
git canister (#285): object ids hashed with SHA-1 collision detection;
ref names held to git's check-ref-format; a tag followed by its first
line, not inflated whole; and no reply staged past the same bound
(#283). Both take the dependency updates of #278 (ic-certification
4.0.2, candid 0.10.42, ic-cdk 0.20.4), which also move the site host
module, though `canisters/site` and `crates/serve` did not change. The
other six were in the tools and the browser (#282, #284).

The pinned container, which now fetches dfx as its release archive
checked by sha256 (#284), built `07ffc32` to `cc4f05d2...35c3` (gz; raw
`23821715...c80d`) for the authority, `b3380861...074d` (gz; raw
`2f6fb7cf...cdcc`) for the git canister and `6e3bff16...bf38` (gz; raw
`d3596dd5...f4d1`) for the site host module the git canister embeds;
the same recipe had rebuilt v0.3.28 to both of its live modules first.
CI built the tag on a GitHub Actions x86_64 runner ([run 50676542936](https://github.com/attested-labs/ic-git/actions/runs/50676542936)) and agreed
byte for byte on every module. The combined build, the rollback
artifact, built to `34cdc358...fd9a`; the tree's governor to
`9416523c...d2b6`, which neither governor runs. The e2e, split, with
the upgrade from v0.3.28: 505/1 on the tree of #283 to #285, the one a
check still expecting the old wording of the ref-name refusal (#286),
then 506/0 on `07ffc32`.

The git canister went first: neither half needs the other's new code.
Git governor b53er's proposal 3 (755.5 G cycles read before), two
chunks, one approval; the authority, still at v0.3.28, published
`ic-git#git` (commit `07ffc32`, `b3380861...074d`) in Sepolia tx
`0x17d1bcc8...1caf`, block 12379739, and `ic-git#site-host` (commit
`07ffc32`, `6e3bff16...bf38`) in tx `0xa4a6a9a9...8881`, block
12379740, and the git canister upgraded ic-vote's site host
(`jbylq-daaaa-aaaab-ahhla-cai`) to that module. Then governor kdnwp's
proposal 3 (2,702.5 G read before), three chunks, one approval, cast
by `tools/governor.sh vote`, which now shows the certified proposal
first; the new code published `ic-git#canister` (commit `07ffc32`,
`cc4f05d2...35c3`) in tx `0x3e23df61...a29d`, block 12379759. After: a
clone of ic-git from the raw host fsck-clean (4,007 objects),
`/api/ic-git/pulls` answering, ic-git.com and the site host served,
`tools/verify.mjs` VERIFIED for ic-git and ic-vote, and
`tools/check-module-hash.sh` MATCH for both canisters and both governors.

## v0.3.28, both canisters -- 2026-12-13

Both canisters from one tag, `20f52b6`, the merge of #271: site hosts
(docs/LARGE_SITES.md, legs 1 to 4). v0.3.27 (`4b8cb2a`) was tagged and
built (CI [run 48734167822](https://github.com/DrJesseGlass/ic-git/actions/runs/48734167822))
but never installed; its changes come with this one. The git canister
takes: a page's certified answer covers the Host it was asked at, for
the canister's own host alone (#264); a history too large for one push,
and a push of nothing (#266); files past one answer served in certified
range chunks, and a bundle's `200.html` answering every miss (#267);
the site host canister, on serving code shared with `/site/`
(`crates/serve`, #268), which the git canister creates, fills and alone
controls once a site's owner turns it on (#269), and carries as a
module built from the same commit (#270). The authority takes the other
half: `set_site_host`, charged to the repo's owner, and the timer's
top-up of each host from its owner's balance (#269); and
`publish_site_host_record`, the `ic-git#site-host` record, sent once
`ic-git#git` has gone out for the module the git canister runs (#270).
Both take ic-dev-kit-rs 0.4.3 from crates.io (#262). #271 changes no
canister: it is the verifier core 1.2.0 and extensions 0.5.0.

The pinned container built `20f52b6` to `99b403b3...51cb` (gz; raw
`bbb29197...a6cb`) for the authority, `cfd036ec...2d87` (gz; raw
`fe508c5e...2d90`) for the git canister and `4cf39614...f2ac` (gz; raw
`45a7d91d...80a4`) for the site host module the git canister embeds;
CI built the tag on a GitHub Actions x86_64 runner
([run 49385027265](https://github.com/DrJesseGlass/ic-git/actions/runs/49385027265)) and agreed byte for byte on
every module. The combined build, the rollback artifact, built to
`eeb84a39...57b8`; the tree's governor to `f8755f36...de8d`, which
neither governor runs (both are immutable). The e2e passed on `20f52b6`,
each the first run: combined 621/0 with the upgrade from v0.3.26, the
release both canisters ran, and split 506/0.

The authority went first: the git canister's upgrade asks it, once, for
`ic-git#site-host`, a method v0.3.26 does not have. Governor kdnwp's
proposal 2 (1,281.9 G cycles read before), three chunks, one approval;
the new code published `ic-git#canister` in Sepolia tx
`0xb06d089f...ee77`, block 12329547. Then git governor b53er's proposal
2 (797.1 G read before), two chunks, one approval; the authority
published `ic-git#git` (commit `20f52b6`, `cfd036ec...2d87`) in tx
`0x4a3bd559...6c01`, block 12330968, and `ic-git#site-host` (commit
`20f52b6`, `4cf39614...f2ac`, what the git canister's
`site_host_module` reports) in tx `0xddbde148...bdd3`, block 12330969.
Right after, a clone of ic-git from the raw host was fsck-clean (3,730
objects), `/api/ic-git/pulls` answered, and ic-git.com and
vote.jesse.glass were served; evm-test.jesse.glass served `evm-demo`'s
only file, `contract.hex` (its root answers 404: `evm-demo` holds no
`index.html`). `tools/check-module-hash.sh` reads MATCH for both
canisters and both governors against this record.

Then the pages. main went to the canister's own `ic-git` repo and
`ic-git#site` named `20f52b6` (block 12331906). The extensions' live
suites passed against the release, strict: Chrome 71/71 and Firefox
54/54 (Firefox's first run stopped at its fifth case on a refused
connection to the suite's own proxy; the rerun was clean). Extensions
0.5.0 were published: `ic-git-extension#site` (block 12332574) and
`ic-git-extension-firefox#site` (block 12332576), both VERIFIED by
`tools/verify.mjs` (docs/EXTENSION.md, "Releases"). On 2026-12-14
ic-vote's owner turned on the first site host,
`jbylq-daaaa-aaaab-ahhla-cai`, paying 1.5 T cycles from the owner's
balance after an ICP deposit: its certified controllers are the git
canister alone, its module is `4cf39614...f2ac`, its
`/.well-known/ic-git-site` is certified and names ic-vote at `bed2ced`,
and core 1.2.0's `verify({ siteHost })` reads it VERIFIED against
`ic-vote#site`. The console showed that host as "undefined", a field
name its Candid decoder lacked (#273); main at `5b65016` went to the
`ic-git` repo with the fix, and `ic-git#site` named it (block
12338191).

On 2026-12-15 ic-vote moved to its host: its `HOME` names
`https://jbylq-daaaa-aaaab-ahhla-cai.icp0.io`, and `ic-vote#site` and
`ic-vote#app` name `4e0fd44`, which the host serves and the core reads
VERIFIED there. Extension 0.5.0, unpacked from main, read the live host
in Chrome for Testing 159 and Firefox 162: found on a first visit and
then OK ("ic-vote verified at commit 4e0fd44dd926"), the page running
at its own origin, OK again with no reload, its raw spelling stopped,
http upgraded. The same day the two tenant domains went:
`vote.jesse.glass` (ic-vote's, which the host replaces) and
`evm-test.jesse.glass` (evm-demo's, the domain test of 2026-11-18), each
by `set_site_domains` with an empty list, its DNS records removed, and
its gateway registration deleted (the status request answers 404).
`ic-git.com`, the console's, is the one domain the git canister serves.

## The governor handover -- 2026-12-09

Both canisters changed governors again, for three findings of the
2026-12-05 review that no upgrade could reach, since a governor has no
controllers. The governors of 2026-11-29 (`b404b94e...8a7d`) took a read
sent as an update from anyone and paid some six million cycles for it,
took an approver's change of any size any number of times, and let one
approver keep every open slot. Their successors run v0.3.26's governor,
ic-governor 0.2.0, `a5e48260...367c` (gz; raw `473aa33f...6e9f`), from
the same container run as the release (CI
[run 48345165977](https://github.com/DrJesseGlass/ic-git/actions/runs/48345165977),
byte for byte), with the same approvers (the operator's key and the
offline backup) at 1 of 2, and `after_upgrade` naming
`registry_publish_canister`:

| Canister | Governor until 2026-12-09 | Its handover | Governor since | Trial upgrade, record |
|---|---|---|---|---|
| git canister `34koz` | `eba6u-dqaaa-aaaab-ahgaa-cai` | proposal 5 | `b53er-iyaaa-aaaab-ahg7q-cai` | proposal 1, `becf16f2...dcce`; `ic-git#git` already held (tx `0x5bd21700...b489`, block 12303567), answered again |
| ic-git `umobs` | `egbya-oiaaa-aaaab-ahgaq-cai` | proposal 9 | `kdnwp-tqaaa-aaaab-ahhaa-cai` | proposal 1, `35b9fcfe...487c`; `ic-git#canister` tx `0x8b678633...2058`, block 12303708 |

Each went as on 2026-11-29 (docs/GOVERNOR.md, "The handover of
2026-12-09"). The new governor was created with 2T cycles and
installed, its certified module hash and `info` checked, then its only
controller removed. The old governor's Handover made the operator's key
the target's only controller, the key added the new governor beside
itself, and the new governor's first proposal installed the module the
target already ran. Then the key set the new governor as the only
controller. For ic-git, `feed_set_governor` named `kdnwp`, and a poll
read its first three events by `proposals_page`. The git canister went
first. Each canister had taken v0.3.26 from its old governor before
(below), so each trial installed a module already recorded on chain;
for the git canister the authority answered the trial's record ask with
the transaction that had recorded it, and sent nothing, as it does for
a record it holds.

Right after, `tools/check-module-hash.sh`, reading this record, found
both canisters controlled by their new governors alone, each governor
on `a5e48260...367c` with no controllers, holding 1,491.8 G (`kdnwp`)
and 1,494.1 G (`b53er`); `tools/check-cycles.mjs` read all four
balances through their queries. A `propose` from the anonymous
principal traps in each new governor's `inspect_message` ("only an
approver"), and so does `info` sent as an update ("is not an
operator"), before the governor pays for either. The old two report
`handed_over_to` the operator's key and take no change. The clients'
pins (`DEFAULTS.governor`, `DEFAULTS.gitGovernor`, core 1.1.0) name the
new governors from this commit, and the extensions and the loader carry
them from their next releases. Until then a client judges both
canisters ungoverned, with a warning, never blocked.
`tools/vectors/read_state_governed.json` was captured again after the
handover, so `tools/certified-test.mjs` checks the new pin against the
certified state of umobs and `kdnwp`.

## v0.3.26, both canisters -- 2026-12-09

Both canisters from one tag, `aba98c7`, the merge of #257. The git
canister takes its half of everything merged since v0.3.23, which it
ran until today (v0.3.24 and v0.3.25 were the authority's alone): the
domain rules shared with the authority, which takes a name only with
its DNS proof (#228), and a domain that moves between sites in one call
(#248); a commit with one reading, git's, or none (#239); a domain no
site holds served nothing (#243); a site's tree walk bounded by what it
opens (#237); a push that pays for the deploy job it hands over (#242);
the outbox's half of no item wedging the authority's inbox (#241);
every site page on the shared host sandboxed (#249), which waited until
ic-vote's ballot page had a host of its own; nothing in the tree
declared uncertified (#252), so the verifying gateway at `icp0.io`
refuses `/api` and the git protocol, and the raw host, where every
client reads them, serves them; the ingress filter from ic-dev-kit-rs
(#253); and pull requests (#257): a stored request to merge one branch
into another, opened by a writer and marked merged by the push that
brings its head into its base, read at `/api/<repo>/pulls` and
`/api/<repo>/pull/<id>`. The pages that show them, the repo browser's
list and request view and the console's form, reach users with the
next push of main to the canister's own ic-git repo and its
`ic-git#site` record. The authority takes cycles-ledger deposits on the
custody journal, as ICP deposits are, with a gas refusal at the
fallback fee that says so (#255), and reads its governor's open
proposals by page (#256). The governor's code from this tag is the
successors' (above).

The pinned container built `aba98c7` to `becf16f2...dcce` (gz; raw
`d0f0225b...992c`) for the git canister, `35b9fcfe...487c` (gz; raw
`35495630...100e`) for the authority and `a5e48260...367c` (gz; raw
`473aa33f...6e9f`) for the governor; CI built the tag on a GitHub
Actions x86_64 runner
([run 48345165977](https://github.com/DrJesseGlass/ic-git/actions/runs/48345165977))
and agreed byte for byte on every module. The combined build, the
rollback artifact, built to `a50818ab...2e2d`. The e2e passed on the
merge's tree (run on `0a7b355`, #257's head once main was merged into
it, whose tree `a03a9ddd` is `aba98c7`'s), each the first run: combined
537/0 with the upgrade from v0.3.23, the release the git canister ran;
combined 537/0 with the upgrade from v0.3.25, the authority's; and
split 422/0.

The git canister went first. Git governor eba6u's proposal 4 (869.2 G
cycles read before), one chunk, was executed by one approval; the
authority, still on v0.3.25, published `ic-git#git` (commit `aba98c7`,
this module hash) on its first try in Sepolia tx `0x5bd21700...b489`,
block 12303567. Then governor egbya's proposal 8 (1,496.6 G read
before), three chunks, one approval; the new code published
`ic-git#canister` in tx `0x7c1c80ee...06e7`, block 12303578. Right
after, a clone of ic-git from the raw host was fsck-clean (3,624
objects), `/api/ic-git/pulls` answered, and the sites at ic-git.com,
vote.jesse.glass and evm-test.jesse.glass were served. After the
handover (above) `tools/check-module-hash.sh` found both module hashes
on chain under the new governors, all four canisters above their
floors (umobs 1,429.2 G, the git canister 853.0 G), and the gas float
covered.

## v0.3.25, the authority -- 2026-12-08

The authority's half of everything merged since v0.3.24, #229 to #253;
the git canister's half waits (below). On the authority: no item wedges
the inbox, app canisters follow their owner, and places are per role
(#241); a governed site's root is a vote, `create_repo` asks for the fee
first, and pending changes leave the repo record (#238); a push pays for
the deploy job it hands over, and a repo takes only so many submitted
jobs a day (#242); a domain moves between sites in one call, with its
proof (#248); ICP deposits, gas balances and holds run on ic-custody,
and an unreadable receipt is settled by `gas_settle_hold` (#229, #230,
#247); the EVM signer is ic-evm-signer, with three audit fixes (#251);
the ingress filter and ICRC-21 come from ic-dev-kit-rs, with the voter's
consent text (#253). The Candid interface gains the `SiteRoot` policy
change, `gas_settle_hold`, and two fields on a pending ICP deposit.

The authority goes first. #242 and #248 change both canisters, and a new
authority beside the old git canister changes nothing: no job bytes are
sent, so they read as 0, and the old git side ignores the proven names
and refuses every held name, as before. The git canister's release from
this tag is built and not installed: #249 sandboxes every `/site/` page
on the shared host, where ic-vote's ballot page keeps its voter's key in
`localStorage`, so 34koz keeps v0.3.23 until that page has a host of its
own.

The pinned container built `0dda441`, the merge of #253, to
`d921a11a...c2af` (gz; raw `45ac44b2...5d8f`) for the authority; CI
built the tag on a GitHub Actions x86_64 runner
([run 48111716607](https://github.com/DrJesseGlass/ic-git/actions/runs/48111716607))
and agreed byte for byte on every module. The git canister built to
`1d237982...1d37` (gz; raw `f722042e...d31e`) and the governor to
`ccafac73...2c51`, as at v0.3.20; neither is installed, and both
governors keep `b404b94e...8a7d`. The combined build, the rollback
artifact, built to `aaf0d3fc...dbfe`. Governor egbya's proposal 7, three
chunks, was executed by one approval; the new code published
`ic-git#canister` (commit `0dda441`, this module hash) on its first
try, in Sepolia tx `0x4accfd92...ba11`, block 12296737. The e2e was not
run for this record; each pull request's runs are in its description.

Right after, umobs held 1,578.5 G cycles (1,611.6 G before the
proposal), had no mirror write pending and kept no record to try again.
`tools/check-module-hash.sh` found the module hash above on chain,
egbya as umobs' only controller, both canisters and both governors
above their floors, and the gas float covered.

## v0.3.24, the authority -- 2026-12-06

Recorded late, on 2026-12-08, from the governor's log and the chain. An
audit medium (#228): until now a domain was the first repo's to name it.
Each name a `set_site_domains` list adds now needs a TXT record at
`_ic-git.<domain>` that reads the repo's name, which only the domain's
owner can write; the authority looks it up through HTTPS outcalls at two
DNS-over-HTTPS resolvers, and both must find it. A name the site holds
already is not looked up again, so the domains held then stayed. The git
canister needed no release.

The pinned container built `cabd3c9`, the merge of #228, to
`3ec25725...913e` (gz; raw `33317fc8...741c`) for the authority, and CI
built the tag to the same bytes on a GitHub Actions x86_64 runner
([run 47679407953](https://github.com/DrJesseGlass/ic-git/actions/runs/47679407953)).
It is the module governor egbya's proposal 6 names. One approval executed it, and
the new code published `ic-git#canister` (commit `cabd3c9`, this module
hash) in Sepolia tx `0x5d68e05a...583f`, block 12284349. umobs ran it
until proposal 7, above; this record did not read it from the IC.

## v0.3.23, the git canister -- 2026-12-05

An audit medium (#226). docs/TENANCY.md says nothing but a push moves a
ref, an operator's hand included, and two operator powers broke that:
`set_ref` set any ref to any commit, with no fast-forward check, no feed
entry and no deploy job, and an ungated site served the result at once;
and the cut's import, which writes refs as the source holds them, could
be run again into a git canister in service, by freezing it, importing
from any canister that named it as importer, and thawing. `set_ref` and
`put_object`, the seeding calls from before push, are gone, with
`tools/seed-repo.sh`; and a git canister that thaws after an import was
started imports no more (`transfer::import_closed`), whole or stopped
short, reset or not. The third power the audit named, any operator
authorizing others, stays, and TENANCY.md's operator notes say why.

The pinned container built `248cb37`, the merge of #226, to
`0527b27c...b810` (gz; raw `2152183f...b449`) for the git canister;
CI built the tag on a GitHub Actions x86_64 runner
([run 47413717413](https://github.com/DrJesseGlass/ic-git/actions/runs/47413717413))
and agreed byte for byte on every module. The authority built to
`29e78fc3...8b84`, byte for byte what umobs runs (v0.3.22), and the
governor to `ccafac73...2c51`, as at v0.3.20; neither is installed, and
both governors keep `b404b94e...8a7d`. The combined build, the rollback
artifact, built to `5f209188...2c4e`. Git governor eba6u's proposal 3,
one chunk, was executed by one approval; the authority published
`ic-git#git` (commit `248cb37`, this module hash) on its first try in
Sepolia tx `0xfa914e1c...2c19`, block 12277424. The e2e passed on #226's
tree (`4f37392`, the tree `248cb37` is), each the first run: combined
455/0 (with the upgrade from v0.3.22) and split 349/0.

34koz thawed after its import at the cut, before the close existed: its
`import_status` still reads every page in from umobs (1,999 records,
9 pages) and it is not frozen, so its `post_upgrade` closed the import
for good. No query reads the close; it shows only as an operator's
`import_start` refused as importing no more, which the e2e checks at
the cut's step 16.5. Right after the install, cycles read 913.9 G
(921.5 G before), and umobs' `get_mirrors_pending` and
`registry_pending_records` were empty.

## v0.3.22, the authority -- 2026-12-04

An audit medium (#224). A governor asks its target once, right after an
install, to publish the target's record, and a publish that failed was
never tried again: a tenant's send holding the send lock at that moment,
or an outcall the replicas did not agree on (proposal 5 of 2026-11-12,
v0.3.8, below), left the registry naming the old module until the next
install. The record is now kept in heap and tried again until it lands:
the first wait a minute, doubling to an hour, about a day of tries. One
that finds the lock held waits for it and takes the next turn, no other
send starting before it. The git canister's record, which umobs
publishes, is checked against the module the IC holds for it before
every try. `registry_pending_records` lists what is kept.

The pinned container built `6f27989`, the merge of #224, to
`29e78fc3...8b84` (gz; raw `0278e096...fff0`) for the authority; CI
built the tag on a GitHub Actions x86_64 runner
([run 47396735419](https://github.com/DrJesseGlass/ic-git/actions/runs/47396735419))
and agreed byte for byte on every module. The git canister and the
governor built to the modules of v0.3.20's build, which neither runs:
34koz keeps v0.3.18 and both governors `b404b94e...8a7d`. The combined
build, the rollback artifact, built to `af3c6c57...a373`. Governor
egbya's proposal 5, two chunks, was executed by one approval; the new
code published `ic-git#canister` (commit `6f27989`, this module hash)
on its first try, in Sepolia tx `0xae53df79...6eea`, block 12271251.
The e2e passed on #224's tree (`e245af7`, the tree `6f27989` is), each
the first run: combined 453/0, with new checks that a target whose
publish fails keeps its record to try again and that an upgrade drops
the old module's, and split 347/0.

Right after, umobs held 720.4 G cycles (752.5 G before the proposal),
had no mirror write pending and kept no record to try again.
`tools/check-module-hash.sh` found the module hash above on chain,
egbya as umobs' only controller, both canisters and both governors
above their floors, and the gas float covered.

## v0.3.21, the authority -- 2026-12-03

An audit medium (#221). The git side numbers its outbox items (deploy
jobs, the feed's push events) and the authority takes each number once,
by one mark of the newest it took. The cut copied no outbox: the git
canister numbered from 1 while umobs kept the mark its in-process git
side had left, so the git canister's items up to it were answered as
taken and dropped. The mark is now the named git canister's own
(docs/CANISTER_SPLIT.md, step 13). Neither number could be read on
mainnet, but before the install the tips of evm-demo, registry and
ic-vote were still the commits they last deployed (ic-vote's from
2026-11-13, before the cut): no deploy job or feed event was lost.

The pinned container built `fdfb282`, the merge of #221, to
`9832119e...a699` (gz; raw `e52131fc...8c23`) for the authority; CI
built the tag on a GitHub Actions x86_64 runner
([run 47146287475](https://github.com/DrJesseGlass/ic-git/actions/runs/47146287475))
and agreed byte for byte on every module. The git canister and the
governor built to the modules of v0.3.20's build, which neither runs:
34koz keeps v0.3.18 and both governors `b404b94e...8a7d`. The combined
build, the rollback artifact, built to `23df99f5...48c0`. Governor
egbya's proposal 4, two chunks, was executed by one approval; the new
code published `ic-git#canister` (commit `fdfb282`, this module hash)
in Sepolia tx `0x475a7238...acb2`, block 12264194. The e2e passed on
#221's tree (`a4fafe3`, the tree `fdfb282` is), each the first run:
combined 447/0, with a new check that a push at the copy after the cut
reaches the authority's feed (on the old code it is the one failure,
446/1), and split 347/0.

Right after, umobs held 767.5 G cycles (799.6 G before the proposal)
and had no mirror write pending. `tools/check-module-hash.sh` found the
module hash above on chain, egbya as umobs' only controller, both
canisters and both governors above their floors, and the gas float
covered.

## v0.3.20, the authority -- 2026-12-03

Audit item 7, its third gap (#219). The git canister names the commit
each deploy job is for, and the authority checked only that the commit
was approved, so a git canister that broke its own forward-only rule
could install any approved commit over a newer one. Now a vote-gated
repo deploys its approved commits in the order they were approved: the
authority records when each commit enters the approved set it sends the
git canister, and which have started deploying, and refuses, uncharged,
a deploy of a commit that entered before one that has deployed since
and is still approved. Withdrawing the newer approval is the way back,
as before. A repo from before the record starts from its ballots,
replayed in the order they were cast, and from what its deploy history
says it last installed and deployed on its chain (docs/TENANCY.md,
"Votes").

The pinned container built `6492639`, the merge of #219, to
`10c77f4b...40e5` (gz; raw `9a9cbb12...56ec`) for the authority; CI
built the tag on a GitHub Actions x86_64 runner
([run 47031479944](https://github.com/DrJesseGlass/ic-git/actions/runs/47031479944))
and agreed byte for byte on every module. The git canister built to
`e1aa21ca...44eb` and the governor to `ccafac73...2c51`, which neither
34koz nor the governors run: their code is unchanged since v0.3.19, and
only the lockfile moved them (`pin-project-lite` 0.2.17, which was
yanked, to 0.2.19). Neither is installed: 34koz keeps v0.3.18 and both
governors `b404b94e...8a7d`. The combined build, the rollback artifact,
built to `85cb787b...68dc`. Governor egbya's proposal 3, two chunks,
was executed by one approval; the new code published `ic-git#canister`
(commit `6492639`, this module hash) in Sepolia tx `0xbd7d92f4...349e`,
block 12261289. The e2e passed on #219's tree twice, each run the first
of its kind: combined 446/0 (with the upgrade from v0.3.19) and split
347/0 on `1688647`, and again on `4c84649`, whose tree `6492639` is.

Right after, umobs held 805.7 G cycles (837.5 G before the proposal)
and had no mirror write pending. `tools/check-module-hash.sh` found the
module hash above on chain, egbya as umobs' only controller, both
canisters and both governors above their floors, and the gas float
covered.

## v0.3.19, the authority -- 2026-12-02

Audit item 7 (#216). The authority took two things on the git
canister's word that it can check itself. It charged a repo's owner
whatever bytes and read the git canister named, and every charge funds
the git canister; and it recorded the repo label the git canister gave,
which the name service announces each install under. Now a charge for
more than any push comes to (264 MiB, or a read of 40 billion cycles)
is refused; no owner is charged more push fees than
`push_fees_per_hour`, a new field of the pricing table (2T by default),
an allowance that comes back evenly over the hour; the cover the git
canister holds of an owner is no more than what is left of it, so the
git canister reads no push the allowance would not pay for; and a
repo's label is made from its name here, a git reply that gives another
refused, as is a label a repo or a reservation already holds
(docs/TENANCY.md, "Money").

The pinned container built `ed1b9af`, the merge of #216, to
`b17498c3...19e7` (gz; raw `72e7c225...c63c`) for the authority; CI
built the tag on a GitHub Actions x86_64 runner
([run 46753743802](https://github.com/DrJesseGlass/ic-git/actions/runs/46753743802))
and agreed byte for byte on every module. The git canister built to
`9b9b45a1...ca3f`, the module 34koz runs, and the governor to
`b404b94e...8a7d`, the one both governors run: nothing of either
changed, and 34koz keeps v0.3.18. The combined build, the rollback
artifact, built to `8cbc2804...a37e`. Governor egbya's proposal 2, its
first release, two chunks, was executed by one approval; the new code
published `ic-git#canister` (commit `ed1b9af`, this module hash) in
Sepolia tx `0x1d13a243...3595`, block 12257924. The e2e passed on
#216's tree: combined 446/0 (with the upgrade from v0.3.18) on
`cf95f71`, whose tree `ed1b9af` is, and split 347/0 on `ed1b9af`
itself, on its second run. The first split run, on `cf95f71`, stopped
after 80 checks when the Mac slept on battery with its lid closed (a
push answered 503, then a stale certificate), which caffeinate does not
hold off.

Right after, umobs held 844.9 G cycles (875.9 G before the proposal),
had no mirror write pending, and `get_pricing` gave
`push_fees_per_hour = opt 2T`: the table on mainnet is the default.
`tools/check-module-hash.sh` found the module hash above on chain,
egbya as umobs' only controller, both canisters and both governors
above their floors, and the gas float covered.

## v0.3.18, the git canister -- 2026-11-30

Audit item 6 (#214). A pack's whole entries were stored with the zlib
stream the client sent, and a fetch serves the stored stream as it is.
The inflate here reads a match that reaches back past the start of the
output as zeros, where zlib, and so git, refuses the stream ("invalid
distance too far back"): such an object was taken in under the oid of
those zeros, and every clone of a repo that held it failed in git, for
good, since the first value stored for an oid is the one kept. Every
object a push brings is now stored with a stream deflated here, and
`restream_objects`, an operator's walk of the store, gives any stored
stream git refuses one deflated here (docs/TENANCY.md, Operator notes,
"Stored streams").

The pinned container built `e203942`, the merge of #214, to
`9b9b45a1...ca3f` (gz; raw `85c278b5...86de`) for the git canister;
CI built the tag on a GitHub Actions x86_64 runner
([run 46483087564](https://github.com/DrJesseGlass/ic-git/actions/runs/46483087564))
and agreed byte for byte on every module. The authority built to
`c9a3b429...9a68` (raw `ba43618b...f3a2`), changed from v0.3.17 by
#213's ic-cdk-timers bump alone; nothing installs it, and umobs keeps
v0.3.17. The combined build, the rollback artifact, built to
`d41a7e57...0e53`. Git governor eba6u's proposal 2, its first release,
one chunk, was executed by one approval; the new code had the
authority publish `ic-git#git` (commit `e203942`, this module hash) in
Sepolia tx `0xdc691edd...591d`, block 12245176. The e2e passed on
`e203942` on its first run, combined 443/0 (with the upgrade from
v0.3.17) and split 344/0.

Right after, the operator ran the walk: one page, 2,723 objects
checked, none restreamed, none unreadable, none too large, so no
stream git refuses was ever stored. `tools/check-module-hash.sh` found
the module hash above on chain, eba6u as the git canister's only
controller, and cycles at 936.3 G.

## The governor handover -- 2026-11-29

Both canisters changed governors, so that each is governed by code with
an ingress filter. The first two ran `a71ff65d...641f`, which takes any
signed message and pays for it, so anyone could drain either for free,
and a governor that runs dry takes every upgrade of its canister with
it (docs/GOVERNOR.md, "Its cycles"). Their successors run v0.3.17's
governor, `b404b94e...8a7d` (gz; raw `5e2b37e9...3db6`), from the same
container run as the release (CI
[run 46302078459](https://github.com/DrJesseGlass/ic-git/actions/runs/46302078459),
byte for byte), with the same approvers (the operator's key and the
offline backup) at 1 of 2:

| Canister | Governor until 2026-11-29 | Its handover | Governor since | Trial upgrade, record |
|---|---|---|---|---|
| git canister `34koz` | `3hps4-taaaa-aaaab-ahela-cai` | proposal 9 | `eba6u-dqaaa-aaaab-ahgaa-cai` | proposal 1, `97851473...00cb`; `ic-git#git` tx `0xc09ed9dc...b98e`, block 12240136 |
| ic-git `umobs` | `7kkwl-baaaa-aaaab-ag6rq-cai` | proposal 12 | `egbya-oiaaa-aaaab-ahgaq-cai` | proposal 1, `d88726c3...480c`; `ic-git#canister` tx `0x3359c138...7cfc`, block 12240167 |

Each went the way the first was put in place. The new governor was
created with 2T cycles and installed, its certified module hash and
`info` checked, then its only controller removed. The old governor's
Handover made the operator's key the target's only controller, the key
added the new governor beside itself, and the new governor's first
proposal installed the module the target already ran and published its
record. Then the key set the new governor as the only controller. For
ic-git, `feed_set_governor` named `egbya`. The git canister went first.

Right after, `tools/check-module-hash.sh`, reading this record, found
both canisters controlled by their new governors alone, each governor
on `b404b94e...8a7d` with no controllers, and for the first time read
the governors' own cycles: 1,490.3 G (`egbya`) and 1,494.4 G (`eba6u`).
A `propose` from the anonymous principal traps in each new governor's
`inspect_message`, the filter, before the governor pays for it. The old
two report `handed_over_to` the operator's key and take no change. The
clients' pins (`DEFAULTS.governor`, `DEFAULTS.gitGovernor`) name the
new governors from this commit, and the extensions and the loader carry
them from their next releases. Until then a client judges both
canisters ungoverned, with a warning, never blocked.
`tools/vectors/read_state_governed.json` was captured again after the
handover, so `tools/certified-test.mjs` checks the new pin against the
certified state of umobs and `egbya`.

## v0.3.17, both canisters -- 2026-11-29

Tenants' gas balances (docs/EVM_GAS.md) and the canister fixes of the
2026-11-23 audit. A tenant holds a gas balance in the chain's ck asset
and pays its EVM transactions from it, and ic-git's float is sized in
transactions, checked before a tenant's send and refilled from what
tenants paid (#197 to #200, #204). The refill cannot be held off, and
post_upgrade makes no call (#202). A push never takes a gated site back
(#205), a bare site URL redirects and no site loads in a frame (#206),
and a push is taken in only on its payer's cover, its pack's read is
metered and paid for, and a push refused once taken in pays (#210).
The pages and the extensions of #203, #207 and #208 and the tool of
#209 are in this source, not in either module.

The pinned container built `26ecced`, the merge of #210, to
`d88726c3...480c` (gz; raw `528d4eb5...971c`) for the authority and
`97851473...00cb` (gz; raw `01a325dd...21a7`) for the git canister,
with the combined build, the rollback artifact, at `e1e16051...f164`;
CI built the tag on a GitHub Actions x86_64 runner
([run 46302078459](https://github.com/DrJesseGlass/ic-git/actions/runs/46302078459))
and agreed byte for byte on every module. The git canister went first,
since the new authority writes each payer's cover to it with
`set_cover`, which an older git canister does not have: git governor
proposal 8, one chunk, one approval, and the authority, still v0.3.16,
published `ic-git#git` (commit `26ecced`, this module hash) in Sepolia
tx `0x03636db6...6cb1`, block 12238840. Until the authority followed,
its push policies named no payer, so pushes were taken as before, their
reads stopped at 30B instructions. Then governor proposal 11, two
chunks, one approval, and the new authority published `ic-git#canister`
in Sepolia tx `0x3d3823f4...5bf5`, block 12238945, about 21 minutes
later. The e2e passed on `26ecced` on its first run, combined 436/0
(with the upgrade from v0.3.16) and split 337/0.

Right after, `get_mirrors_pending` on the authority was empty, so the
git canister had taken every mirror write, the first covers with them,
and `tools/check-module-hash.sh` found both module hashes above on
chain, each canister's governor as its only controller, and cycles at
973.6 G (umobs) and 959.8 G (git canister). The operator's
`gas_float_refresh` then read ic-git's EOA (`0x6Ad88e00...848a`) at
0.4376 Sepolia ETH, against a target of 0.1 ETH and a floor of 0.05
(1,000 and 500 transactions at 100,000 gas and the 1 gwei fee cap, no
receipt measured yet), and the watch's float check passed: the floor
held, no open holds, the margin covered. The console and loader of
#207 are not live by this: the pages the canister serves come from the
repos it holds, so they arrive with a push of this repository there and
new site records.

## v0.3.16, both canisters -- 2026-11-22

The fixes of the 2026-11-18 review of the tenant-facing calls, #161 to
#190, one PR each: among them, a deploy installs only into its own
repo's canister (#161), a transfer is an offer the new owner takes
(#163), a push is charged for what it stores (#164), a trapping build
is its own failed deploy (#166), a deploy's gas has a ceiling and is
priced (#168), signed messages are refused before either canister pays
for them (#182, #183), and each repo has its own EVM deploy log (#190).
Also in this source: the reserved canister hosts (#158), the
certifier's caps (#159) and the extensions' host check (#160). The
first release of the authority since v0.3.11.

The pinned container built `cd03f5c`, the merge of #190, to
`f41c5716...19b7` (gz; raw `9cfafce1...d9ea`) for the authority and
`e78d7736...b211` (gz; raw `cb1bc118...826e`) for the git canister,
with the combined build, the rollback artifact, at `f3b240bc...b95c`;
CI built the tag on a GitHub Actions x86_64 runner
([run 45063265055](https://github.com/DrJesseGlass/ic-git/actions/runs/45063265055))
and agreed byte for byte on every module. The git canister went first,
since the new authority calls its `standings` (#171, #174): git
governor proposal 7, one chunk, one approval, and the authority
published `ic-git#git` (commit `cd03f5c`, this module hash) in Sepolia
tx `0x4a9ead21...a908`, block 12191894. Then governor proposal 10, two
chunks, one approval, and the new authority published `ic-git#canister`
in Sepolia tx `0xcd52f74d...d6e6`, block 12191908. The e2e passed on
`cd03f5c`, combined 371/0 and split 265/0, on a second run: the first
lost calls without an error, then met a clock jump from the host
sleeping mid-run, and its split pass stopped while starting the
network.

Right after, `tools/check-module-hash.sh` found both module hashes
above on chain, each canister's governor as its only controller, and
cycles at 1,119.0 G (umobs) and 997.6 G (git canister). The console
change of #189 is not live by this: the page the canister serves is
the one in the ic-git repo it holds, so it arrives with a push of this
repository there and a new site record.

That push followed the same day: `main` at `99ed643` (the merge of
this release's record, #191) into the canister's `ic-git` repo, a
fast-forward of 36 commits from `c9b2009`, and `ic-git#site`
republished (Sepolia nonce 46, tx `0x2172842e...ce33`, block 12192042).
`tools/verify.mjs ic-git index.html` verifies at `99ed643`, and the
page the canister serves is byte for byte `browser/index.html` at that
commit, the console of #189 with it.

## v0.3.15, the git canister -- 2026-11-18

The API says where two histories part (#153;
crates/git/src/graph.rs): `GET /api/<repo>/compare/<rev>[?base=<rev>]`
gives the merge base of two revs, how many commits each has that the
other has not, and the head's own commits, newest first. The repo
browser's compare view that reads it (#154) is in the same commit's
source.

The pinned container built `2f0e0f0`, the merge of #154, to
`60cef0fb...8c93` (gz; raw `04df6c95...8e14`) for the git canister; CI
built the tag on a GitHub Actions x86_64 runner
([run 44225760148](https://github.com/DrJesseGlass/ic-git/actions/runs/44225760148))
and agreed byte for byte on every module. The authority built to
`56aa3419...196b` once more: nothing of it changed, nothing installs
it, and umobs keeps v0.3.11; the combined build, the rollback artifact,
to `1dedbdf4...b6c5`. Git governor proposal 6 was executed by one
approval; the new code had the authority publish `ic-git#git` (commit
`2f0e0f0`, this module hash) in Sepolia tx `0x0ecc5954...d1d0`, block
12160419. The e2e ran on both builds: split 200/0 before the merge of
#154, combined 301/0 on the merge. The combined run was a second one:
the first stopped at the start of its governor section, 210 checks
passed and none failed, with nothing in its output to say why, and was
not explained.

Right after, at `34koz-jyaaa-aaaab-ahejq-cai.icp0.io`,
`/api/ic-git/compare/HEAD?base=db8f2bd...` answered that the canister's
ic-git repo (at `b158e2c`) is 75 commits ahead of `db8f2bd` and none
behind, parting at `db8f2bd` itself, which is what
`git rev-list --count db8f2bd..b158e2c` gives; the other way round, none
ahead and 75 behind; a rev that names nothing, 404; the site answers as
before. `tools/check-module-hash.sh` found the module hash above on
chain and the governor as the only controller. The compare view is not live by this: the page
the canister serves is the one in the ic-git repo it holds, which is at
`b158e2c`, so the view arrives with a push of this repository there and
a new site record.

That push followed the same day: `main` at `c9b2009` (the merge of
this release's record, #155) into the canister's `ic-git` repo, a
fast-forward of four commits from `b158e2c`, and `ic-git#site`
republished (Sepolia nonce 43, tx `0x674bb729...6901`, block 12162179).
`tools/verify.mjs ic-git index.html` verifies at `c9b2009`, once the
transaction is mined: run straight after the publish it still reads
the record before. The compare view shows on the canister's own page:
HEAD against `db8f2bd` is 79 commits ahead and none behind, all 79
listed, 173 files changed, the counts `git rev-list --count` and
`git diff --name-status -M100%` give.

## v0.3.14, the git canister -- 2026-11-18

The API says which files a commit changed (#149;
crates/git/src/diff.rs): `GET /api/<repo>/diff/<rev>[?base=<rev>]`
lists the files that differ between two commits' trees, compared by
object id, with the blobs on each side and exact renames paired. The
repo browser's commit view that shows the lines (#150) is in the same
commit's source.

The pinned container built `34f7fd9`, the merge of #150, to
`c110f3c0...a775` (gz; raw `fda17a5d...2081`) for the git canister; CI
built the tag on a GitHub Actions x86_64 runner
([run 44207996732](https://github.com/DrJesseGlass/ic-git/actions/runs/44207996732))
and agreed byte for byte on every module. The authority built to
`56aa3419...196b` once more: nothing of it changed, nothing installs
it, and umobs keeps v0.3.11; the combined build, the rollback artifact,
to `677124a9...f615`. Git governor proposal 5 read the target's cycles
first (1,042 G), staged the module in one chunk, and one approval
executed it; the new code had the authority publish `ic-git#git`
(commit `34f7fd9`, this module hash) in Sepolia tx `0x366c4333...a1d3`,
block 12158031. The e2e ran on both builds (split 199/0 before the
merge of #150, combined 300/0 on the merge).

Right after, at `34koz-jyaaa-aaaab-ahejq-cai.icp0.io`,
`/api/ic-git/diff/HEAD` answered with the 14 files of the commit the
canister's ic-git repo is at (`db8f2bd`) against its parent, and a base
that names nothing with 404; the site, its miss and the index answer as
before. The commit view is not live by this: the page the canister
serves is the one in the ic-git repo it holds, which is at `db8f2bd`,
so the view arrives with a push of this repository there and a new
site record.

That push followed the same day: `main` at `b158e2c` (the merge of
this release's record, #151) into the canister's `ic-git` repo, a
fast-forward of 75 commits from `db8f2bd`, and `ic-git#site`
republished (Sepolia nonce 41, tx `0x95ef4176...57df`, block 12158080).
`tools/verify.mjs ic-git index.html` verifies at `b158e2c`, and the
commit view shows on the canister's own page: the merge of #150, four
files against its parent, each file's count of lines the one
`git show --numstat` gives.

## v0.3.13, the git canister -- 2026-11-17

The sites are certified at their own domains (#146, #147;
crates/git/src/certify.rs): a domain's entries carry the request's Host
and method in their hash, so a domain's `/` is told from another's and
from the canister host's index; the canister host keeps every path a
domain's site took; and a domain's 404 is certified under `/site/` too,
at the entries the canister host holds there. The HEAD fix found at
v0.3.12 ships with it.

The pinned container built `be2fd6f`, the merge of #147, to
`ea7dc44f...1311` (gz; raw `ed9427b1...67b1`) for the git canister; CI
built the tag on a GitHub Actions x86_64 runner
([run 44162124208](https://github.com/DrJesseGlass/ic-git/actions/runs/44162124208))
and agreed byte for byte on every module. The same runs built the
authority to `56aa3419...196b`, the hash v0.3.12's commit gave: nothing
of it changed, nothing installs it, and umobs keeps v0.3.11; and the
combined build to `381b4f81...3889`, the rollback artifact. Git governor
proposal 4 read the target's cycles first (1,049 G), staged the module
in one chunk, and one approval executed it; the new code had the
authority publish `ic-git#git` (commit `be2fd6f`, this module hash) in
Sepolia tx `0x2b6d155c...9337`, block 12157125. The e2e ran on both
builds against the local verifying gateway (split 196/0 before the
merge of #147, combined 297/0 on the merge).

Right after, at `34koz-jyaaa-aaaab-ahejq-cai.icp0.io`, the verifying
gateway served `/site/ic-git/` 200 to GET and to HEAD (503 at v0.3.12),
the site's miss and the no-site answer 404, and the index and the API
as before. What it has not served is a site at a domain: no site has
one yet, so the domain form is checked by the unit tests and by the
e2e's reads of `http_request`, and by no gateway until the first live
domain.

## v0.3.12, the git canister -- 2026-11-17

The sites are certified (#144; VISION.md F0.5, crates/git/src/certify.rs):
the git canister keeps a certification tree over every URL of every
site, its root is the canister's certified data, and each site response
carries the `IC-Certificate` header, so the IC's verifying gateway, the
non-raw host and every custom domain, serves them; the git protocol,
`/api` and the index declare no certification, which the gateway passes.
The first release through the git canister's governor since the cut.

The pinned container built `483699d`, the merge of #144, to
`0be0bb4d...335e` (gz; raw `5245957b...3614`) for the git canister; CI
built the tag on a GitHub Actions x86_64 runner
([run 43996412291](https://github.com/DrJesseGlass/ic-git/actions/runs/43996412291))
and agreed byte for byte on all three modules. The same runs built the
authority to `56aa3419...196b`, which nothing installs: nothing umobs
serves changed, and it keeps v0.3.11; and the combined build to
`faed7796...cfa`, the rollback artifact. Git governor proposal 3 read
the target's cycles first (1,058 G), staged the module in one chunk,
and one approval executed it; the new code had the authority publish
`ic-git#git` (commit `483699d`, this module hash) in Sepolia tx
`0x01937f20...93dc`, block 12151353. Right after,
`https://34koz-jyaaa-aaaab-ahejq-cai.icp0.io/site/ic-git/` answered 200
with the certificate header, the first page the verifying gateway ever
served from ic-git. The e2e ran before the merge on both builds against
the local verifying gateway (split 187/0, combined 288/0 with the
upgrade from v0.3.11).

One thing the install showed: a HEAD request at a site URL on the
verifying host answers 503, since the canister answered HEAD with the
plain 404 while the gateway held the URL to its certified page. Fixed
in the source after this release (HEAD reads what GET reads); it ships
with the next one.

## v0.3.11 -- 2026-11-16

The two lessons of the cut, in code (#140, #141): the authority reports
its cycles (`cycle_balance`, a public query, as the git canister's; the
watch holds both canisters to a 500 G floor and `tools/governor.sh`
refuses to propose to a target under 200 G), and the fee-history read
is at the finalized head with a fallback the operator sets
(`evm_set_fee_fallback`) for when the RPC cluster's nodes still
disagree. The combined build `8ab7783f...94cc` is kept as the rollback
artifact; the git canister's module did not change.

The pinned container built `ef7722f`, the merge of #141, to
`f90c5c03...7225` (gz; raw `9ac02dbe...8bb1`); CI built the tag on a
GitHub Actions x86_64 runner
([run 43924565432](https://github.com/DrJesseGlass/ic-git/actions/runs/43924565432))
and agreed byte for byte on all three modules. Governor proposal 9
staged it in two chunks and one approval executed it; the new code
published `ic-git#canister` (commit `ef7722f`, this module hash) in
Sepolia tx `0x480e6b15...4580`, block 12149606. Right after, umobs
answered `cycle_balance` for the first time, 1.31 T, and the operator
set the fallback (50 gwei cap, 2 gwei tip). No e2e for this release:
the changes are unit-tested and the publish path ran live at the
install.

## The cut -- 2026-11-16

ic-git is two canisters now (docs/CANISTER_SPLIT.md, step 16): umobs the
authority, the git canister the store and the server of every site. The
cut was run in one afternoon, each step checked against the IC's
certified state, and rehearsed first by `tools/e2e-local.sh` with
`BASE_REF=v0.3.8`: 276 checks on `5c5c88e`, the upgrade from v0.3.8 and
every cut step included.

1. **16.0, a step the runbook had not listed.** umobs ran v0.3.8, which
   predates the freeze and the export (step 13, #125), so governor
   proposal 7 first installed v0.3.10's combined build
   `b6868caa...d45b`, the last one-canister release. Its first
   execution failed: umobs was out of cycles, 8.2 G short of what the
   install costs, which nothing had reported since only the governor
   can read a canister's status. The operator deposited 1 T and
   `tools/governor.sh execute 7` installed it. Its `ic-git#canister`
   publish failed on `eth_feeHistory` consensus even at the safe head,
   so no record names that module; it ran for about an hour.
2. **16.1 and 16.2.** The freeze; the git canister named as the importer,
   frozen, and `import_start` pulled umobs' git side in 9 pages: 1,999
   records, 8,455,212 bytes. umobs' digest, stepped three times by the
   operator, read `062496c6...6ee4`, the same as the copy's, over the
   same count.
3. **16.3.** Proposal 8 installed the authority build `1e9ce2a1...8e57`
   over the same state and published `ic-git#canister` (commit
   `5c5c88e`, that hash) in Sepolia tx `0x4d4a72f3...4597`, block
   12148567.
4. **16.4 and 16.5.** `set_git_canister` named `34koz`; every mirror was
   taken at once (`get_mirrors_pending` empty) and no top-up was due,
   the git canister being above its 1 T floor. The git canister thawed.
5. **The first `ic-git#git` record.** Proposal 2 of the git canister's
   governor installed the same module again, and the authority, now
   taking the git canister's message, published `ic-git#git` (commit
   `5c5c88e`, `d5b5bba7...49a7`) in tx `0x8cd09003...de7c`, block
   12148580.
6. **Afterwards.** `/site/...` on umobs answers 308 to the same path on
   the git canister; the loader's and ic-vote's sites read VERIFIED
   through it; `tools/check-module-hash.sh` asks both pairs and reads
   MATCH for all six. umobs keeps the git-side records in stable
   memory, unread, for the rollback window.

Two things the cut taught. A canister whose only controller is a
governor reports its cycles to nobody: the authority now has a public
`cycle_balance` as the git canister has, the watch reads both against a
floor, and `tools/governor.sh` refuses to propose to a target that
cannot pay (in the release after v0.3.10). And the fee-history read
fails outcall consensus at the latest and at the safe head alike, so
the read moved to the finalized head and the operator can set a
fallback cap and tip (`evm_set_fee_fallback`) that a publish uses when
the read still fails (the same release).

## The git canister -- 2026-11-15 to 16

Canister: `34koz-jyaaa-aaaab-ahejq-cai`, the git side of the split
(docs/CANISTER_SPLIT.md, step 15). Controller since 2026-11-16: its own
governor `3hps4-taaaa-aaaab-ahela-cai` alone. Until the cut (step 16)
it holds nothing and serves nothing; umobs stays the one canister the
sites are read from and keeps v0.3.8.

| Date | Commit | Tag | Module hash (sha256 of the wasm) | On-chain match | Independent rebuilds |
|---|---|---|---|---|---|
| 2026-11-16 | `28288c9` | `v0.3.9` | `d5b5bba727500ef3f5446b6e8751e96a6f7d69185baf237407a702cfc32549a7` (gz) | MATCH, 2026-11-16 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 43806589563](https://github.com/DrJesseGlass/ic-git/actions/runs/43806589563), identical hash; installed by the operator's key, then again by governor proposal 1 |
| 2026-11-16 | `5c5c88e` | `v0.3.10` | `d5b5bba727500ef3f5446b6e8751e96a6f7d69185baf237407a702cfc32549a7` (gz, byte for byte v0.3.9's) | MATCH, 2026-11-16 | deployer and GitHub Actions ([run 43906147760](https://github.com/DrJesseGlass/ic-git/actions/runs/43906147760)), identical hash; installed by governor proposal 2 after the cut, which published the first `ic-git#git` record |
| 2026-11-17 | `483699d` | `v0.3.12` | `0be0bb4d9d52ce5b4503b232b0edc1ffc1377e6befa4293d010ea6c562c7335e` (gz) | MATCH, 2026-11-17 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 43996412291](https://github.com/DrJesseGlass/ic-git/actions/runs/43996412291), identical hash; installed by git governor proposal 3 |
| 2026-11-17 | `be2fd6f` | `v0.3.13` | `ea7dc44fcc6b120f5e790ee2152e7028786706cf75aebde4643278aa98f81311` (gz) | MATCH, 2026-11-17 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 44162124208](https://github.com/DrJesseGlass/ic-git/actions/runs/44162124208), identical hash; installed by git governor proposal 4 |
| 2026-11-18 | `34f7fd9` | `v0.3.14` | `c110f3c0d0a188cde060856dc91680e1c40c8f6b34160458de7d41f27e87a775` (gz) | MATCH, 2026-11-18 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 44207996732](https://github.com/DrJesseGlass/ic-git/actions/runs/44207996732), identical hash; installed by git governor proposal 5 |
| 2026-11-18 | `2f0e0f0` | `v0.3.15` | `60cef0fb28beff3b69ca838529e1a8e604c80016ebe07eb2324856e53bbf8c93` (gz) | MATCH, 2026-11-18 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 44225760148](https://github.com/DrJesseGlass/ic-git/actions/runs/44225760148), identical hash; installed by git governor proposal 6 |
| 2026-11-22 | `cd03f5c` | `v0.3.16` | `e78d773634fec54c727690611ede2c4a3b263dfdd908b284858dcafa3634b211` (gz) | MATCH, 2026-11-22 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 45063265055](https://github.com/DrJesseGlass/ic-git/actions/runs/45063265055), identical hash; installed by git governor proposal 7 |
| 2026-11-29 | `26ecced` | `v0.3.17` | `97851473ca6062fb088382d44b1d45f0e88f03db9ca49f88754675c2568000cb` (gz) | MATCH, 2026-11-29 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 46302078459](https://github.com/DrJesseGlass/ic-git/actions/runs/46302078459), identical hash; installed by git governor proposal 8 |
| 2026-11-30 | `e203942` | `v0.3.18` | `9b9b45a142876f89b49dbdc8d91b1efcf8394a0f128b87ae9632274918d9ca3f` (gz) | MATCH, 2026-11-30 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 46483087564](https://github.com/DrJesseGlass/ic-git/actions/runs/46483087564), identical hash; installed by git governor eba6u's proposal 2 |
| 2026-12-05 | `248cb37` | `v0.3.23` | `0527b27cfd754913f3a4762ec2fcc678687021458b659b22b6f3dfb93c77b810` (gz) | MATCH, 2026-12-05 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 47413717413](https://github.com/DrJesseGlass/ic-git/actions/runs/47413717413), identical hash; installed by git governor eba6u's proposal 3 |
| 2026-12-09 | `aba98c7` | `v0.3.26` | `becf16f2246a9c38884f59c557f23217b7b8521880543ae9b7b605da0e6ddcce` (gz) | MATCH, 2026-12-09 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 48345165977](https://github.com/DrJesseGlass/ic-git/actions/runs/48345165977), identical hash; installed by git governor eba6u's proposal 4, and again by its successor b53er's proposal 1 |
| 2026-12-13 | `20f52b6` | `v0.3.28` | `cfd036eccff53816777e70a0d9f188bf123daab544ba63346349aab111282d87` (gz) | MATCH, 2026-12-13 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 49385027265](https://github.com/DrJesseGlass/ic-git/actions/runs/49385027265), identical hash; installed by git governor b53er's proposal 2 |
| 2026-12-20 | `07ffc32` | `v0.3.29` | `b3380861a458ace826a37e9646c8220ddebc8d63e6ce5f655397a4981f49074d` (gz) | MATCH, 2026-12-20 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 50676542936](https://github.com/attested-labs/ic-git/actions/runs/50676542936), identical hash; installed by git governor b53er's proposal 3 |
| 2026-12-22 | `0e2b5d2` | `v0.3.30` | `1930dc9d75aee65c51fa30bcfd01e2908a606b6c96b50a7141022a05d56b4f29` (gz) | MATCH, 2026-12-22 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 51184340161](https://github.com/attested-labs/ic-git/actions/runs/51184340161), identical hash; installed by git governor b53er's proposal 4 |
| 2027-01-01 | `10d0729` | `v0.4.0` | `a5c4e7d2d2b5ae28c74021a408df4209a02ae430330860cf90a9b5fb69ed3725` (gz) | MATCH, 2027-01-01 | deployer (pinned container, macOS arm64 host under emulation); GitHub Actions amd64 runner, [run 53201596262](https://github.com/attested-labs/ic-git/actions/runs/53201596262), identical hash; installed by git governor b53er's proposal 5 |

The pinned container built `28288c9`, the merge of #135, to
`d5b5bba7...49a7` (gz; raw `f25d202c...98fd`) for the git canister;
CI built the tag on a GitHub Actions x86_64 runner and agreed byte for
byte. The same runs built umobs' combined module to `e73c9d05...b7a6`,
which nothing installs (umobs is upgraded next by the cut, to the
authority build), and the tree's governor to `16a8df63...35f3`, which
neither governor runs: the lock file moved after v0.3.8, and the
governor module that is pinned everywhere is still v0.3.6's
`a71ff65d...641f`.

The rollout followed step 15 of docs/CANISTER_SPLIT.md, each step
checked against the IC's certified state:

1. 2026-11-16: the operator's key installed `d5b5bba7...49a7` into the
   empty canister with its one init argument, the authority
   `umobs-yiaaa-aaaab-agyrq-cai`; the certified module hash matched the
   build. The installer and the backup approver (`s72nn...6ae`) are on
   its admin allowlist (`list_authorized`), so the cut's `freeze`,
   `import_start` and `unfreeze` stay callable once the governor is its
   only controller.
2. The second governor: created on the same subnet with 2 T cycles and
   installed from the attested governor artifact, `a71ff65d...641f`,
   the module `7kkwl` runs, with the git canister as its target and the
   same policy as the first governor's, 1 of 2 with both approvers, from
   init. Its certified module hash matched; then its only controller was
   removed, certified controllers `[]`.
3. Added as a second controller of the git canister, and one upgrade run
   through it while the operator could still repair anything: proposal 1
   installed the module the canister already ran, staged in one chunk
   and approved. It executed with `record not published`: the governor
   asks its target for `ic-git#git` after an install, the git canister
   asks the authority to publish it, and umobs, still the one-canister
   build, has no `publish_git_record` until the cut (16.4). Expected; the
   first `ic-git#git` record follows the cut.
4. The handover: the operator's key set the git canister's controllers
   to the governor alone, its last act as a controller. Certified
   afterwards: the git canister `[3hps4...]`, the governor `[]`.
   `tools/check-module-hash.sh` asks both pairs the same three questions
   and reads MATCH for all six.

The clients pin the second governor beside the first
(`DEFAULTS.gitGovernor` in `core/verifier.js`, synced into the loader
and both extensions). A client without the pin judges the git canister
ungoverned and warns, never approves; nothing is served from it before
the cut, so the published loader and the store extensions can follow at
their own pace.

## The governor -- 2026-10-11 to 14

ic-git's code now changes only by a vote. The governor
(`canisters/governor`, docs/GOVERNOR.md) is ic-git's only controller and
has none of its own: canister `7kkwl-baaaa-aaaab-ag6rq-cai`, module
`a71ff65df07a3d3b79e383f7bf8b7bf912fd0bac5135936ed2c4cd90b68a641f` (gz;
raw `afaf8511...8190`), built from `v0.3.6` (`018bf4d`) in the same
container run as ic-git, on the deployer's machine and on CI
([run 38019976528](https://github.com/DrJesseGlass/ic-git/actions/runs/38019976528)),
byte for byte. With no controllers that module is its code for good;
`verified.json` holds it under `governor`.

The rollout followed docs/GOVERNOR.md, each step checked against the
IC's certified state with the core's own reader:

1. 2026-10-11: created on ic-git's subnet and installed with ic-git as
   its target and the operator's key (`3kq6u...wqe`) as its one approver;
   the certified module hash matched the build.
2. Its only controller removed; certified controllers `[]`.
3. Added as a second controller of ic-git, and one real upgrade run
   through it while the operator could still repair anything: proposal 1
   installed the module ic-git already ran (`eb61f0e1...62a2`), staged in
   two chunks and approved, and the new code published `ic-git#canister`
   (commit `018bf4d`, that module hash; Sepolia tx `0x55b2cbf0...b8ed`,
   block 11893685), which the registry reads back.
4. 2026-10-14: proposal 2 made the policy 1 of 2, adding a backup
   approver (`s72nn...6ae`, an encrypted dfx identity kept offline) so
   that losing one key cannot freeze ic-git; the backup proved itself by
   proposing and withdrawing a no-op (proposal 3).
5. The handover: the operator's key set ic-git's controllers to the
   governor alone, its last act as a controller. Certified afterwards:
   ic-git `[7kkwl...]`, the governor `[]`. The module hash watch still
   reads MATCH, and every published site record still verifies.

From here a release is a governor proposal (`tools/governor.sh
propose-upgrade`, then `vote`), each recorded in the governor's public
log and, on execution, as `ic-git#canister` on chain. The operator role
inside ic-git (registry address, EVM and Solana settings, pricing) is
unchanged: those are calls the code allows, not changes to it.

## v0.3.8 -- 2026-11-12

The canister split so far, still one canister (docs/CANISTER_SPLIT.md):
phase 2 (#89 to #95: deploy artifacts travel with proofs that the
authority checks, governed repos deploy `.wasm` only, the workspace
crates, the git side's mirrors of the authority's decisions) and phase 3
steps 6 to 10 (#97 to #101: the authority owns the deploy configs and its
own record of every repo, both directions become async interfaces,
following approvals moves to the git side, registry records carry
proofs). The candid interface is unchanged.

The pinned container built `2469a17`, the merge of #101, to
`375c7ed6...c8f9` (gz; raw `3b868b7a...0f41`); the same run rebuilt the
governor to the module it runs, `a71ff65d...641f`. CI built the tag on a
GitHub Actions x86_64 runner
([run 43281752572](https://github.com/DrJesseGlass/ic-git/actions/runs/43281752572))
and agreed byte for byte, for ic-git and for the governor. Same recipe
and base image digest as v0.3.7.

Proposal 5 staged the module in two chunks and one approval executed
it. The install succeeded, but the new code's `ic-git#canister` publish
failed before broadcast: the replicas' answers to `eth_feeHistory` did
not reach consensus (a transient outcall error). The governor asks for
the record only after an install, so proposal 6 installed the same
module again, as proposal 1 did, and that run published `ic-git#canister`
(commit `2469a17`, this module hash) in Sepolia tx `0x1b288796...c411`,
block 12120810, which the registry reads back. Between the two, the
verifiers graded ic-git governed with a warning, since the record still
named v0.3.7's module.

Gated by `tools/e2e-local.sh`: 179 checks on `9e67f2c`, the head of
#101, whose tree is the merge's, including the upgrade from v0.3.7.
Before the upgrade the deploy queue was empty and ic-vote's site and app
both ran `55ed3b9`; after both upgrades the IC reported module hash
`375c7ed6...c8f9` and the governor as the only controller, ic-vote's
site and app still ran `55ed3b9`, and nothing was queued.

## v0.3.7 -- 2026-10-27

Activity feeds (#83), and the first release installed by a vote rather
than by a controller's key. `GET /feed/<repo>` and `GET /feed` serve
Atom (docs/TENANCY.md, "Feeds"; docs/GOVERNOR.md, "Following it"):
pushes awaiting votes, ballots with their reasons, thresholds reached,
policy ballots, deploys and registry records; `/feed` mirrors the
governor, which has no controllers and so cannot serve one itself.

The release path was the one docs/GOVERNOR.md describes. The pinned
container built `73ffa5b`, the merge of #83, to
`72e21a48...ea95` (gz; raw `3be18da0...d238`); the same run rebuilt the
governor to the module it runs, `a71ff65d...641f`. `tools/governor.sh
propose-upgrade` opened proposal 4 and staged the module in two chunks
until it hashed to the proposal's; one approval reached 1 of 2 and
executed it in the same call. The new code published `ic-git#canister`
(commit `73ffa5b`, this module hash) in Sepolia tx `0x2df9df0e...b029`,
block 12001546. Afterwards the IC reported module hash `72e21a48...ea95`
and the governor as the only controller.

Then `feed_set_governor` named the governor and the first poll mirrored
11 events into `/feed`: proposals 1 to 4 with their ballots and outcomes.

Gated before the deploy by `tools/e2e-local.sh`: 176 checks on
`0a5171a`, the branch head, whose canister crate is the merge's. Same
recipe and base image digest as v0.3.6. CI built the tag on a GitHub
Actions x86_64 runner
([run 40427156571](https://github.com/DrJesseGlass/ic-git/actions/runs/40427156571))
and agreed byte for byte, for ic-git and for the governor.

## v0.3.6 -- 2026-10-10

`registry_publish_canister` (#77), and the shorter `deploy_now` consent
message (#73). The new endpoint publishes `ic-git#canister` -- the commit
ic-git was built from and the sha256 of its installed module -- and only
a controller can call it. It is the governor's (`canisters/governor`,
docs/GOVERNOR.md): after each upgrade it installs, the governor asks the
new code to record itself on chain, as `<repo>#app` records a governed
backend. The governor was released in the same tag, built by the same
recipe (its own hash on the CI run below), and is not yet deployed; this
release was installed by the operator, still the canister's controller.

Gated before the deploy by `tools/e2e-local.sh`: 155 checks on `589cba0`,
the branch head, whose ic-git crate is the tag's (review changed only the
governor, its tools and docs), including the governor's whole life
against a second ic-git. After the upgrade all five published site
records still verified with `tools/verify.mjs`, and the core's certified
reader certified the new module hash and the controller.

Same recipe and base image digest as v0.3.5. The raw wasm inside the
gzip hashes to `14459d2b...8907`. The deployer's build was made at
`589cba0` before the merge; CI built the tag on a GitHub Actions x86_64
runner and agreed byte for byte.

## v0.3.5 -- 2026-10-08

Registry writes carry a 1M gas limit (#72). ic-vote's poll canister
(`gjob4-qqaaa-aaaab-ag4mq-cai`) became the first governed app canister on
2026-10-08, and the first governed deploy's `ic-vote#app` record failed
on chain: the transaction (Sepolia nonce 20, `0xd68214fa...16a2`) used
its whole 150k gas limit and reverted. `eth_estimateGas` against the live
contract explained it -- the same `set` costs 57k when the key exists
(the `ic-git#site` republish of v0.3.4) and 354k when it does not, since
Sepolia now prices a fresh storage slot far above the classic 22.1k. Every
first record for a repo would have failed the same way while republishes
passed. The limit is now a named constant with the measurements beside
it; unused gas is refunded, so the limit only sets what the canister's
EOA must hold at the time of the send. The deploy status reads `app
record tx 0x...`, since it reports the broadcast, not inclusion. Nothing
else changed.

Gated before the deploy by `tools/e2e-local.sh`: 120 checks on the branch
commit `a5b5a92`. The merge commit `a23ee31` differs from it only in
comments and a documentation paragraph, which still moves the module hash
(panic-location strings carry line numbers), so the tag was rebuilt and
is what the row records. After the upgrade all five published site records
still verified with `tools/verify.mjs`, and the core's certified reader
certified the new module hash and the controller from the IC's state
certificate. The console was not moved: `/site/ic-git/` still serves and
verifies at `db8f2bd`, whose page is unchanged by this release.

Same recipe and base image digest as v0.3.4. The raw wasm inside the
gzip hashes to `0002b3ab...ad01`. Two hosts agreed byte for byte: the
deployer's arm64 machine running the amd64 image under emulation, and a
GitHub Actions x86_64 runner.

## v0.3.4 -- 2026-10-07

Governed app canisters (#69; docs/GOVERNANCE.md section 2, docs/TENANCY.md
"Governed app canisters"). A repo's owner can hand its app canister to
ic-git alone with `govern_app_canister`: the owner is removed as a
controller, so the backend's code changes only by a commit the voters
approve. One-way, owner only, and only with votes required. The policy
locks with it: the owner's direct changes to the required votes, the
voters, the ownership and the deploy config are refused, required votes
can never return to 0, and `propose_policy_change` is the one path left,
a ballot on the change itself under the same K-of-N and objection rule as
a commit, applied the moment it is reached. Every install into a governed
canister is recorded on chain as `<repo>#app` (the commit and the module's
sha256, which is the hash the IC certifies for the canister), the way
`<repo>#site` records a served page. `/api/<repo>/info` reports
`governed`; `/api/<repo>/proposals` lists pending changes with their
ballots. The console shows a GOVERNED badge, a governance panel, and the
governing step behind a typed confirmation. No repo is governed yet;
ic-vote's poll canister is the first intended one.

Gated before the deploy by `tools/e2e-local.sh`: 120 checks on this
commit, including a governed-backend section (the controller change on
the replica, every lock, policy changes applied under K = 1 and held
under K = 2 by a second approval or an objection, an install into the
governed canister after two approvals with the IC's module hash equal to
the status's) and an upgrade from v0.3.3 -- what mainnet ran -- over
state that release wrote. After the upgrade all five published site
records still verified with `tools/verify.mjs`, and the core's own
certified reader (`readCanisterState`, docs/CERTIFIED.md) certified the
new module hash and the controller from the IC's state certificate. The
console (`/site/ic-git/`) was then moved to this commit -- `main` pushed
into the canister's `ic-git` repo and `ic-git#site` republished (Sepolia
nonce 19, tx `0xc4a8d96a...bf48`) -- and verifies at `db8f2bd`.

Same recipe and base image digest as v0.3.3. The raw wasm inside the
gzip hashes to `cae6fc73...48f5`. Two hosts agreed byte for byte: the
deployer's arm64 machine running the amd64 image under emulation, and a
native x86_64 GitHub runner triggered by the tag push.

## v0.3.3 -- 2026-10-06

Objection ballots (#64, #65). A voter can now approve, reject, or
object with a reason. An objection counts -1: a commit passes when
approvals minus objections reach `required_votes`, so it is not a veto
but costs one more approval to overcome, and its reason is in front of
the other voters -- in `get_votes`, in `/api/<repo>/votes/<commit>`
with the running count, and in the wallet's consent message for the
objection itself. `cast_ballot(repo, commit, Approve|Reject|Object,
opt reason)` is the new call; `vote(repo, commit, bool)` stays and maps
onto it. An objection on a served commit rolls the site and the app
back to the approved commit before it, the way a withdrawn approval
does. The rule is `ic-multisig` 0.2.0's, from crates.io, shared with
ic-vote; ballots recorded by earlier releases read unchanged.
docs/TENANCY.md, "Votes".

Gated before the deploy by `tools/e2e-local.sh`: 87 checks on this
commit, including the new objections section (an objection holds a
deploy until one more approval outweighs it; the reason reaches the
API and the consent message; an objection after a deploy rolls back)
and an upgrade from v0.3.2 -- what mainnet ran -- over state that
release wrote. After the upgrade all five published site records
(ic-git, ic-vote, ic-git-loader, ic-git-extension,
ic-git-extension-firefox) still verified with `tools/verify.mjs`.

Same recipe and base image digest as v0.3.2. The raw wasm inside the
gzip hashes to `2bbe2009...a172`. Three builds agreed byte for byte:
the deployer's arm64 machine running the amd64 image under emulation,
once on the branch before the merge and once on the tag, and a native
x86_64 GitHub runner triggered by the tag push.

## v0.3.2 -- 2026-10-03

One canister change, #60: check E, the scan run when a site record is
published, now refuses what the browser extensions' pinned policy
refuses at run time -- inline event handlers, `style=` attributes,
`javascript:` URLs, external stylesheets, `@import` in an inline style,
and a script or style inside SVG or MathML -- so a page that publishes
is a page the extensions run. Every published site passes it.

Gated before the deploy by `tools/e2e-local.sh`: 69 checks on this
commit, including an upgrade from v0.3.1 -- what mainnet ran -- over
state that release wrote. After the upgrade all five published site
records (ic-git, ic-vote, ic-git-loader, ic-git-extension,
ic-git-extension-firefox) still verified with `tools/verify.mjs`.

Same recipe and base image digest as v0.3.1. The raw wasm inside the
gzip hashes to `66df85cc...6e77`. Two hosts agreed byte for byte: the
deployer's arm64 machine running the amd64 image under emulation, and a
native x86_64 GitHub runner triggered by the tag push.

## v0.3.1 -- 2026-09-28

Fixes and hardening on v0.3.0; no state migrations. Canister changes, #37
to #42: EVM sends sign with the next nonce kept in stable memory rather
than the providers' pending count, which replicas disagreed on, and a
publish that fails before its broadcast refunds its charge (#37); every
operator-only endpoint, including the EVM and Solana ones that checked
the allowlist alone, uses the one operator guard (#38), and billing
exemption follows the same rule (#39); and the subresource scanner skips
what the browser never parses as markup -- comments to their tokenizer
end, script and other raw-text bodies to their end tag, only in plain
HTML -- so an honest page is no longer refused over strings in its own
code, with the bypasses a review found closed (#42). The last is what
lets the loader (docs/LOADER.md) be published as a site record.

Gated before the deploy by `tools/e2e-local.sh`: 69 checks on this
commit, including an upgrade from v0.3.0 -- what mainnet ran -- over
state that release wrote through its own API: a signing-required repo, a
key-bound token, a vote-gated site behind its tip. After the upgrade both
published site records still verified with `tools/verify.mjs`.

Same recipe and base image digest as v0.3.0. The raw wasm inside the
gzip hashes to `5ab7c2f6...41e6`. Two hosts agreed byte for byte: the
deployer's arm64 machine running the amd64 image under emulation, and a
native x86_64 GitHub runner triggered by the tag push.

## v0.3.0 -- 2026-09-26

The release that makes approvals, pushes and funding what the tenancy
design promised. Canister changes since v0.2.2, #26 to #35: a site and
the app both follow the repo's newest approved commit (#26); push tokens
expire, can be listed and revoked by id, and stop working when their
minter loses write access (#27, #29); the optional ic-name-service
announce, and lower-kebab repo labels unique per repo (#28, #32); tokens
bound to an SSH key, with pushes signed by it over HTTPS (#30); deposits
from ICP through the cycles minting canister (#33); ic-dev-kit-rs 0.4
(#34); and one operator rule plus the operator purge of dead token
records (#35).

Gated before the deploy by `tools/e2e-local.sh`: 57 checks on this commit
on a local replica with the NNS ledger and CMC, including an upgrade from
v0.2.2 -- what mainnet ran -- over state that release wrote. After the
upgrade the migrations were visible on mainnet: the existing push tokens
listed without a minter and expiring 30 days out, and every repo's info
reporting `require_signed_push`.

Same recipe and base image digest as v0.2.2. The raw wasm inside the gzip
hashes to `75d3de45...faaf`. Two hosts agreed byte for byte: the
deployer's arm64 machine running the amd64 image under emulation, and a
native x86_64 GitHub runner triggered by the tag push.

## v0.2.2 -- deployed 2026-09-24 to 26, recorded 2026-09-26

Recorded late. v0.2.2 was tagged on 2026-09-24 and deployed without a
record here, so on 2026-09-26 `tools/check-module-hash.sh` reported the
live module as one nobody had recorded -- the drift watch doing its job.
A rebuild of the tag in the pinned container, from a worktree at `v0.2.2`,
matched the IC's certified module hash byte for byte, so the running code
is this source; the exact deploy date was not logged and is bounded by
the tag and the check.

Three merges changed the canister crate since v0.2.1: the console's deploy
configuration (#20), ICRC-21 consent messages and the ICRC-10 standards
list so wallets will sign console calls (#22), and clippy cleanups (#23).
Same recipe and base image digest as v0.2.1. The raw wasm inside the gzip
hashes to `cb6eba84...90be`. Two hosts agreed: a native x86_64 GitHub
runner triggered by the tag push on 2026-09-24, and the deployer's arm64
machine running the amd64 image under emulation on 2026-09-26.

## v0.2.1 -- 2026-09-22

Three merges changed the canister crate since v0.2.0, and all three are in
the hash. Votes now go through the ic-multisig crate rather than a local
rule set (#16: tenancy.rs, store.rs, lib.rs and the new dependency). The
crate is taken from crates.io instead of a git tag (#18): the dependency is
`ic-multisig = "0.1"`, resolved to 0.1.1, with Cargo.lock pinning the
registry checksum. The deploy-on-push demo (#17) added the
`GET /api/<repo>/deploys` route in api.rs and a `target` field on persisted
deploy records in deploy.rs; the demo's own files under `demo/` are outside
the crate. The voting behaviour is the same, counted on the crate's checked
path since every ballot the canister stores was authenticated by the IC on
the way in. Same recipe and base image digest as v0.2.0. The raw wasm inside the gzip hashes to
`703563cd...1cfc`. Two hosts agreed byte-for-byte: the deployer's arm64
machine running the amd64 image under emulation, and a native x86_64
GitHub runner triggered by the tag push.

## v0.2.0 -- 2026-09-02

Multi-tenancy (docs/TENANCY.md): accounts, ownership and roles, votes that
gate the deploy queue, storage rent and push fees, per-user app canisters,
and the wallet console. First release where the canister custodies tenant
balances, and the first installed as a gzipped module: the on-chain hash is
of `git_canister.wasm.gz`; the raw wasm inside hashes to `f49a6d04...360c`,
identical to the build of the merge commit `37e2c3e` before the gzip step
was added, so the recipe change touched nothing in the module.

## v0.1.2 -- 2026-09-01

Adds the read-only JSON API (`/api/...`) and the self-hosted repo browser
(`browser/index.html`). Same recipe and base-image digest as before. The
pre-merge commit `cc3aa28` and the merge commit `2dd941d` produced the same
hash: the review follow-up between them changed only the page, doc comments
and tests, none of which reach the wasm.

## v0.1.1 -- 2026-09-01

Adds admin-allowlist management (`authorize`, `deauthorize`,
`list_authorized`) so a controller cutover can hand over the admin API, not
only the upgrade key. Same recipe and base-image digest as v0.1.0. The hash
was produced twice on two freshly created VMs (the first VM's disk was
corrupted by a full host disk after the compile had already printed the
hash; the rebuild on a new VM printed the same one). A GitHub Actions runner,
native x86_64 and sharing no machine with the deployer, then rebuilt the tag
and reported MATCH against the live module hash: K=2 in the pinned-container
lineage.

## v0.1.0 -- 2026-09-01

The first build of this canister that anyone other than the deployer can
reproduce. The module that ran before it (hash `736e2344...`) was built before
the path-remapping pins existed and embedded the deployer's own cargo registry
paths, so no second machine could ever have matched it; that is the gap this
row closes.

Recipe: `Dockerfile.build` at the tagged commit, `--platform=linux/amd64`,
rustc 1.94.1 (`rust-toolchain.toml`), dfx 0.31.0 in the container, base image
`rust:1.94.1-slim-bookworm` resolved to
`sha256:cf9dd0ec73e75f827fe59123fff9dc65af1a1c8363c3c31ee8d7f8ad0b6a5fb2`.

Two builds from two contexts agreed byte-for-byte before the deploy, and the
canister was then upgraded with that exact artifact; `--check` from the tagged
commit reported MATCH against the live module hash the same day. The builds: one from
a working checkout, one from a detached clean worktree of the tag running the
tag's own `tools/reproducible-build.sh --docker --check`. The artifact
contains zero host paths (`strings | grep /Users` is empty; every dependency
path reads `/cargo/registry/...`).

Lineage caveat, stated once so nobody reads the table as more than it is:
every rebuild listed above is the *pinned-container* lineage. It verifies the
source and the recipe. It does not verify the toolchain; a diverse-toolchain
rebuild (see "Trusting trust") is still an open row.
