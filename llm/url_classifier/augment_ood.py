"""Add out-of-distribution safe URLs and brand-impersonation hard negatives.

The base PhiUSIIL splits contain no famous domains such as github.com or
google.com. A URL-only model trained only on that distribution calls those
unfamiliar domains phishing with very high confidence. This script builds a
domain-grouped augmentation:

* safe URLs from well-known legitimate sites, including "phishy-looking" paths
  like /login and /verify;
* phishing hard negatives that use the same brand tokens on attacker-owned
  hosts, subdomains and prefix tricks.

A separate probe split uses domains that never enter train/val/test, so the
effect can be measured on genuinely unseen popular domains. No network access
is performed; all URLs are constructed from static strings.
"""
from __future__ import annotations

import hashlib
import json
import random
from pathlib import Path

from llm.url_classifier.prepare_data import DEFAULT_OUT, registrable_domain

DEFAULT_TARGET = Path("data/processed/qwen_url_ood")

LEGIT_DOMAINS = """
github.com www.github.com gist.github.com
google.com www.google.com accounts.google.com classroom.google.com drive.google.com docs.google.com mail.google.com calendar.google.com maps.google.com news.google.com
youtube.com www.youtube.com music.youtube.com
wikipedia.org www.wikipedia.org en.wikipedia.org ru.wikipedia.org
stackoverflow.com www.stackoverflow.com serverfault.com superuser.com stackexchange.com
microsoft.com www.microsoft.com login.microsoftonline.com support.microsoft.com office.com outlook.com live.com
apple.com www.apple.com support.apple.com icloud.com
amazon.com www.amazon.com aws.amazon.com console.aws.amazon.com
cloudflare.com www.cloudflare.com dash.cloudflare.com
openai.com www.openai.com platform.openai.com chatgpt.com
example.com www.example.com
python.org www.python.org pypi.org www.pypi.org
nodejs.org www.nodejs.org npmjs.com www.npmjs.com
gitlab.com www.gitlab.com bitbucket.org www.bitbucket.org
reddit.com www.reddit.com old.reddit.com
linkedin.com www.linkedin.com
facebook.com www.facebook.com
instagram.com www.instagram.com
twitter.com www.twitter.com x.com www.x.com
netflix.com www.netflix.com
spotify.com www.spotify.com
dropbox.com www.dropbox.com
zoom.us www.zoom.us
slack.com www.slack.com
atlassian.com www.atlassian.com
jetbrains.com www.jetbrains.com
docker.com www.docker.com
githubusercontent.com raw.githubusercontent.com
apache.org www.apache.org
mozzilla.org mozilla.org www.mozilla.org
oracle.com www.oracle.com
ibm.com www.ibm.com
salesforce.com www.salesforce.com
stripe.com www.stripe.com
paypal.com www.paypal.com
ebay.com www.ebay.com
walmart.com www.walmart.com
target.com www.target.com
booking.com www.booking.com
airbnb.com www.airbnb.com
tripadvisor.com www.tripadvisor.com
w3.org www.w3.org
ietf.org www.ietf.org
nasa.gov www.nasa.gov
europa.eu www.europa.eu
unesco.org www.unesco.org
khanacademy.org www.khanacademy.org
coursera.org www.coursera.org
udemy.com www.udemy.com
medium.com www.medium.com
substack.com www.substack.com
wordpress.com www.wordpress.com
blogger.com www.blogger.com
tumblr.com www.tumblr.com
pinterest.com www.pinterest.com
tiktok.com www.tiktok.com
telegram.org www.telegram.org
whatsapp.com www.whatsapp.com
signal.org www.signal.org
proton.me www.proton.me
protonmail.com www.protonmail.com
duckduckgo.com www.duckduckgo.com
bing.com www.bing.com
yahoo.com www.yahoo.com
baidu.com www.baidu.com
yandex.ru www.yandex.ru
vk.com www.vk.com
mail.ru www.mail.ru
rambler.ru www.rambler.ru
habr.com www.habr.com
habr.ru www.habr.ru
github.io www.github.io
vercel.app www.vercel.app
netlify.app www.netlify.app
herokuapp.com www.herokuapp.com
yandex.cloud www.yandex.cloud
rambler.co www.rambler.co
tinkoff.ru www.tinkoff.ru
sberbank.ru www.sberbank.ru
avito.ru www.avito.ru
ozon.ru www.ozon.ru
wildberries.ru www.wildberries.ru
kinopoisk.ru www.kinopoisk.ru
rutube.ru www.rutube.ru
ok.ru www.ok.ru
mail.ch www.mail.ch
protonmail.ch www.protonmail.ch
swisscows.com www.swisscows.com
startpage.com www.startpage.com
mojeek.com www.mojeek.com
brave.com www.brave.com
opera.com www.opera.com
vivaldi.com www.vivaldi.com
firefox.com www.firefox.com
thunderbird.net www.thunderbird.net
calibre-ebook.com www.calibre-ebook.com
audacityteam.org www.audacityteam.org
blender.org www.blender.org
inkscape.org www.inkscape.org
gimp.org www.gimp.org
libreoffice.org www.libreoffice.org
openoffice.org www.openoffice.org
ubuntu.com www.ubuntu.com
debian.org www.debian.org
fedoraproject.org www.fedoraproject.org
archlinux.org www.archlinux.org
gentoo.org www.gentoo.org
slackware.com www.slackware.com
centos.org www.centos.org
redhat.com www.redhat.com
suse.com www.suse.com
alpine-linux.org www.alpinelinux.org
raspberrypi.org www.raspberrypi.org
arduino.cc www.arduino.cc
r-project.org www.r-project.org
julialang.org www.julialang.org
perl.org www.perl.org
ruby-lang.org www.ruby-lang.org
php.net www.php.net
mysql.com www.mysql.com
postgresql.org www.postgresql.org
sqlite.org www.sqlite.org
mongodb.com www.mongodb.com
redis.io www.redis.io
rabbitmq.com www.rabbitmq.com
nginx.com www.nginx.com
httpd.apache.org tomcat.apache.org
jenkins.io www.jenkins.io
kubernetes.io www.kubernetes.io
helm.sh www.helm.sh
terraform.io www.terraform.io
ansible.com www.ansible.com
puppet.com www.puppet.com
chef.io www.chef.io
grafana.com www.grafana.com
prometheus.io www.prometheus.io
datadoghq.com www.datadoghq.com
newrelic.com www.newrelic.com
splunk.com www.splunk.com
elastic.co www.elastic.co
sentry.io www.sentry.io
circleci.com www.circleci.com
travis-ci.com www.travis-ci.com
teamcity.com www.teamcity.com
pip.pypa.io pypa.io www.pypa.io pypi.org www.pypi.org docs.python.org www.python.org python.org files.pythonhosted.org
xtool.ru www.xtool.ru sky.pro www.sky.pro go.sky.pro
readthedocs.io docs.readthedocs.io www.readthedocs.io
developer.mozilla.org developers.google.com
numpy.org www.numpy.org pandas.pydata.org
fastapi.tiangolo.com flask.palletsprojects.com django.org
""".split()

PROBE_DOMAINS = """
adobe.com www.adobe.com
figma.com www.figma.com
notion.so www.notion.so
linear.app www.linear.app
vercel.com www.vercel.com
svelte.dev www.svelte.dev
react.dev www.react.dev
angular.dev www.angular.dev
vuejs.org www.vuejs.org
deno.com www.deno.com
rust-lang.org www.rust-lang.org
go.dev www.go.dev
golang.org www.golang.org
kotlinlang.org www.kotlinlang.org
swift.org www.swift.org
flutter.dev www.flutter.dev
firebase.google.com firebase.com
samsung.com www.samsung.com
xiaomi.com www.xiaomi.com
lenovo.com www.lenovo.com
dell.com www.dell.com
hp.com www.hp.com
intel.com www.intel.com
nvidia.com www.nvidia.com
amd.com www.amd.com
cisco.com www.cisco.com
siemens.com www.siemens.com
bosch.com www.bosch.com
philips.com www.philips.com
ikea.com www.ikea.com
decathlon.com www.decathlon.com
aliexpress.com www.aliexpress.com
shopify.com www.shopify.com
squarespace.com www.squarespace.com
godaddy.com www.godaddy.com
namecheap.com www.namecheap.com
digitalocean.com www.digitalocean.com
linode.com www.linode.com
hetzner.com www.hetzner.com
cloud.google.com console.cloud.google.com
azure.microsoft.com portal.azure.com
github.dev www.github.dev
stackoverflow.blog www.stackoverflow.blog
""".split()

BRANDS = """
github google classroom amazon apple microsoft outlook office paypal stripe
facebook instagram linkedin whatsapp telegram netflix spotify spotify-account
dropbox docs drive accounts support security verify login aws aws-console
youtube wikipedia reddit example steam discord slack zoom
""".split()

ATTACKER_PREFIXES = """
secure-login account-verify verify-account account-check login-support
secure-portal account-recovery service-check auth-center verify-session
""".split()

ATTACKER_TLDS = ["top", "xyz", "site", "online", "click", "pw", "works", "live"]

SAFE_PATHS = [
    "", "/", "/login", "/signin", "/account", "/account/login", "/help",
    "/docs", "/support", "/verify", "/verify?ref=email", "/auth?next=%2Fhome",
    "/reset-password", "/privacy", "/status", "/dashboard", "/settings",
    "/signin?utm_source=email", "/login?redirect=%2Fhome", "/user/login",
    "/account/verify", "/security/check", "/password/reset", "/support/ticket",
    "/help/faq", "/docs/api", "/status/health", "/auth/google", "/auth/callback",
    "/blog", "/about", "/contact", "/careers", "/terms", "/legal/privacy",
    # Realistic documentation/article/tool paths. PhiUSIIL safe URLs are mostly
    # bare domains, so without these the structural model learns "path => threat".
    "/en/stable/cli/pip_list/",
    "/en/stable/cli/pip_install/",
    "/en/stable/reference/pip_show/",
    "/docs/en/stable/cli/module_name/",
    "/docs/api/v2/reference/endpoint_name/",
    "/reference/python-module-version/",
    "/v/python-module-version/",
    "/v1/python_module_version/",
    "/api/python-module-version/",
    "/tools/python-module-version/",
    "/tools/version-checker/python-module/",
    "/blog/2025/04/python-module-version/",
    "/blog/posts/how-to-check-module-version/",
    "/articles/python-module-version/",
    "/wiki/Python_module_version",
    "/wiki/en/python_module_version",
    "/questions/12345678/python-module-version/",
    "/qa/python-module-version/",
    "/seo-banner-top-wiki-englishtest",
    "/seo-banner/top-wiki-englishtest/",
    "/catalog/python-module-version/",
    "/product/python-module-version/",
    "/search?q=python+module+version",
    "/help/en/stable/cli/pip_list/",
    "/support/en/stable/cli/pip_list/",
    "/status/en/stable/cli/pip_list/",
    "/user/guide/python-module-version/",
    "/docs/guide/python-module-version/",
    "/en/latest/guide/python_module_version/",
    "/video/220754053_456246717/",
    "/video/1234567890abcdef/",
    "/watch?v=abc123DEF456",
    "/en/stable/cli/pip_list/?utm_source=docs&utm_medium=search",
    "/v/python-module-version/?ref=search",
]

QUOTAS = {
    "train": {0: 6000, 1: 6000},
    "val": {0: 1500, 1: 1500},
    "test": {0: 1500, 1: 1500},
    "probe": {0: 1000, 1: 1000},
}


def split_for(domain: str, seed: int) -> str:
    digest = hashlib.sha256(f"{seed}:{domain}".encode("utf-8")).digest()
    bucket = int.from_bytes(digest[:8], "big") % 100
    if bucket < 70:
        return "train"
    if bucket < 85:
        return "val"
    return "test"


def safe_urls(domain: str) -> list[str]:
    urls = []
    for scheme in ("https", "http"):
        for path in SAFE_PATHS:
            urls.append(f"{scheme}://{domain}{path}")
    if not domain.startswith("www."):
        for scheme in ("https", "http"):
            for path in ("/", "/login", "/verify?ref=email", "/docs"):
                urls.append(f"{scheme}://www.{domain}{path}")
    return urls


def phishing_urls(brand: str, attacker: str) -> list[str]:
    return [
        f"https://{brand}-login.{attacker}/",
        f"https://{brand}.secure-check.{attacker}/verify",
        f"https://accounts-{brand}.{attacker}/signin",
        f"https://{attacker}/{brand}/login",
        f"https://{attacker}/?service={brand}&action=verify",
        f"https://{brand}.com.{attacker}/",
        f"http://{brand}-support.{attacker}/reset-password",
        f"https://{attacker}/account/{brand}/confirm?step=2",
    ]


def attacker_domain(index: int) -> str:
    prefix = ATTACKER_PREFIXES[index % len(ATTACKER_PREFIXES)]
    tld = ATTACKER_TLDS[(index // len(ATTACKER_PREFIXES)) % len(ATTACKER_TLDS)]
    return f"{prefix}-{index:03d}.{tld}"


def read_existing_domains(base: Path) -> set[str]:
    domains: set[str] = set()
    for name in ("train.jsonl", "val.jsonl", "test.jsonl"):
        path = base / name
        if not path.exists():
            continue
        with path.open(encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    domains.add(str(json.loads(line).get("domain", "")))
    return domains


def collect(seed: int, existing: set[str]) -> tuple[dict[str, list[dict]], set[str]]:
    buckets: dict[str, list[dict]] = {name: [] for name in QUOTAS}
    seen_urls: set[str] = set()
    used_groups: set[str] = set(existing)

    def add(url: str, label: int, group: str, split: str) -> None:
        if url in seen_urls:
            return
        seen_urls.add(url)
        buckets[split].append({"url": url, "label": label, "domain": group})

    # Safe popular domains. The whole registrable-domain group stays in one split.
    for domain in LEGIT_DOMAINS:
        group = registrable_domain(domain)
        if group in used_groups:
            continue
        split = split_for(group, seed)
        used_groups.add(group)
        for url in safe_urls(domain):
            add(url, 0, group, split)

    # Unseen safe domains for the final probe; never used in train/val/test.
    for domain in PROBE_DOMAINS:
        group = registrable_domain(domain)
        if group in used_groups:
            continue
        used_groups.add(group)
        for url in safe_urls(domain):
            add(url, 0, group, "probe")

    # Brand-impersonation hard negatives. Each attacker group also stays in one split.
    for index in range(600):
        attacker = attacker_domain(index)
        group = registrable_domain(attacker)
        if group in used_groups:
            continue
        split = "probe" if index >= 500 else split_for(group, seed)
        used_groups.add(group)
        rng = random.Random(seed + index)
        brands = rng.sample(BRANDS, k=4)
        for brand in brands:
            for url in phishing_urls(brand, attacker):
                add(url, 1, group, split)

    return buckets, used_groups


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_TARGET)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    existing = read_existing_domains(args.base)
    buckets, used_groups = collect(args.seed, existing)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    stats: dict = {
        "source": "static popular-domain allowlist + generated brand-impersonation negatives",
        "base_splits": str(args.base),
        "seed": args.seed,
        "generated_groups": len(used_groups - existing),
        "domain_overlap_with_base": len(existing & (used_groups - existing)),
        "probe_domains_are_unseen": True,
        "splits": {},
    }

    for split, quota in QUOTAS.items():
        rows = buckets[split]
        rng = random.Random(args.seed + (0 if split == "probe" else 10))
        selected: list[dict] = []
        for label, limit in quota.items():
            pool = [row for row in rows if row["label"] == label]
            rng.shuffle(pool)
            selected.extend(pool[:limit])
        rng.shuffle(selected)
        path = args.out_dir / f"{split}.jsonl"
        with path.open("w", encoding="utf-8") as fh:
            for row in selected:
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        counts = {str(label): sum(1 for row in selected if row["label"] == label) for label in (0, 1)}
        stats["splits"][split] = {
            "rows": len(selected),
            "class_counts": counts,
            "domains": len({row["domain"] for row in selected}),
        }

    (args.out_dir / "stats.json").write_text(
        json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(stats, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
