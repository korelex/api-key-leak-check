#!/usr/bin/env python3
"""Build the seeded benchmark corpus: one small git repo per case.

Usage: python3 benchmark/gen_corpus.py OUT_DIR [--seed N]

Every key is fabricated at run time from a seeded random generator, in the
real format of its provider, so the corpus is the same on every machine and
no key-shaped string is ever committed to this repo (GitHub push protection
and provider secret scanning would flag it). None of these keys work.

Each case folder holds the repo plus a sidecar file, OUT_DIR/<case>.json,
with the ground truth: whether the case is a leak, which paths count as
finding it, and which leak path it exercises. The sidecar sits next to the
repo, not inside it, so no scanner reads it.
"""
import json
import os
import random
import shutil
import subprocess
import sys
import base64

# ---------------------------------------------------------------- keys
ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
HEX = "0123456789abcdef"
LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
UPPERDIG = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
B64 = ALNUM + "+/"
URLSAFE = ALNUM + "_-"


class Keys:
    """Fake keys in each provider's published or observed format.

    Prefixes are split ("sk-" "ant-") so this file never holds a key-shaped
    string itself.
    """

    def __init__(self, seed):
        self.r = random.Random(seed)

    def s(self, alphabet, n):
        """n random characters. The last one is always a letter or digit: a
        trailing - or _ breaks the word-boundary match most scanners use, and
        we want to measure the rules, not that edge."""
        out = [self.r.choice(alphabet) for _ in range(n)]
        if n and out[-1] in "-_+/":
            out[-1] = self.r.choice(ALNUM)
        return "".join(out)

    def anthropic(self):  return "sk-" + "ant-api03-" + self.s(URLSAFE, 93) + "AA"
    def anthropic_admin(self): return "sk-" + "ant-admin01-" + self.s(URLSAFE, 93) + "AA"
    def openai_proj(self):  return "sk-" + "proj-" + self.s(URLSAFE, 74) + "T3Blbk" + "FJ" + self.s(URLSAFE, 74)
    def openai_svcacct(self): return "sk-" + "svcacct-" + self.s(URLSAFE, 74) + "T3Blbk" + "FJ" + self.s(URLSAFE, 74)
    def openai_legacy(self): return "sk-" + self.s(ALNUM, 20) + "T3Blbk" + "FJ" + self.s(ALNUM, 20)
    def openrouter(self):  return "sk-" + "or-v1-" + self.s(HEX, 64)
    def google(self):      return "AI" + "za" + self.s(URLSAFE, 35)
    def groq(self):        return "gsk" + "_" + self.s(ALNUM, 52)
    def xai(self):         return "xa" + "i-" + self.s(ALNUM, 80)
    def huggingface(self): return "hf" + "_" + self.s(LETTERS, 34)
    def mistral(self):     return self.s(ALNUM, 32)
    def cohere(self):      return self.s(ALNUM, 40)
    def azure_openai(self): return self.s(HEX, 32)
    def together(self):    return self.s(HEX, 64)
    def deepseek(self):    return "sk-" + self.s(HEX, 32)
    def perplexity(self):  return "pp" + "lx-" + self.s(ALNUM, 48)
    def replicate(self):   return "r8" + "_" + self.s(ALNUM, 37)
    def fireworks(self):   return "fw" + "_" + self.s(ALNUM, 24)
    def langsmith(self):   return "lsv2" + "_pt_" + self.s(HEX, 32) + "_" + self.s(HEX, 10)
    def pinecone(self):    return "pc" + "sk_" + self.s(ALNUM, 5) + "_" + self.s(ALNUM, 64)
    def elevenlabs(self):  return "sk" + "_" + self.s(HEX, 48)
    def aws_id(self):      return "AK" + "IA" + self.s(UPPERDIG, 16)
    def aws_secret(self):  return self.s(B64, 40)
    def github(self):      return "gh" + "p_" + self.s(ALNUM, 36)
    def stripe(self):      return "sk" + "_live_" + "51" + self.s(ALNUM, 97)
    def slack(self):       return "xo" + "xb-" + self.s("0123456789", 12) + "-" + self.s("0123456789", 13) + "-" + self.s(ALNUM, 24)

    # Key types added with the standalone pattern set (v1.2).
    def langfuse(self):    return "sk-" + "lf-" + "-".join(self.s(HEX, n) for n in (8, 4, 4, 4, 12))
    def cerebras(self):    return "cs" + "k-" + self.s("abcdefghijklmnopqrstuvwxyz0123456789", 48)
    def together_v1(self): return "tgp" + "_v1_" + self.s(URLSAFE, 43)
    def nvidia(self):      return "nv" + "api-" + self.s(URLSAFE, 64)
    def tavily(self):      return "tv" + "ly-dev-" + self.s(ALNUM, 32)
    def google_oauth(self): return "GOC" + "SPX-" + self.s(URLSAFE, 28)
    def azure_storage(self): return "AccountName=demo;Account" + "Key=" + self.s(B64, 86) + "=="
    def digitalocean(self): return "do" + "p_v1_" + self.s(HEX, 64)
    def stripe_webhook(self): return "wh" + "sec_" + self.s(ALNUM, 32)
    def shopify(self):     return "sh" + "pat_" + self.s(HEX, 32)
    def slack_webhook(self): return "https://hooks." + "slack.com/services/T" + self.s(UPPERDIG, 8) + "/B" + self.s(UPPERDIG, 8) + "/" + self.s(ALNUM, 24)
    def discord_webhook(self): return "https://discord.com/api/" + "webhooks/" + self.s("0123456789", 18) + "/" + self.s(URLSAFE, 68)
    def telegram(self):    return self.s("123456789", 10) + ":" + "AA" + self.s(URLSAFE, 33)
    def twilio(self):      return "S" + "K" + self.s(HEX, 32)
    def sendgrid(self):    return "S" + "G." + self.s(URLSAFE, 22) + "." + self.s(URLSAFE, 43)
    def mailgun(self):     return "ke" + "y-" + self.s(HEX, 32)
    def resend(self):      return "r" + "e_" + self.s(ALNUM, 8) + "_" + self.s(ALNUM, 24)
    def db_url(self):      return "postgres" + "://app:" + self.s(ALNUM, 24) + "@db." + self.s("abcdefghijklmnop", 12) + ".supabase.co:5432/postgres"
    def supabase_secret(self): return "sb" + "_secret_" + self.s(URLSAFE, 31)
    def neon(self):        return "na" + "pi_" + self.s("abcdefghijklmnopqrstuvwxyz0123456789", 64)
    def planetscale(self): return "psc" + "ale_tkn_" + self.s(URLSAFE, 43)
    def gitlab(self):      return "gl" + "pat-" + self.s(URLSAFE, 20)
    def npm(self):         return "np" + "m_" + self.s(ALNUM, 36)
    def pypi(self):        return "py" + "pi-AgE" + self.s(URLSAFE, 120)
    def dockerhub(self):   return "dc" + "kr_pat_" + self.s(URLSAFE, 27)
    def vercel(self):      return "vc" + "p_" + self.s(ALNUM, 56)
    def netlify(self):     return "nf" + "p_" + self.s(ALNUM, 36)
    def linear(self):      return "lin" + "_api_" + self.s(ALNUM, 40)
    def notion(self):      return "nt" + "n_" + self.s(ALNUM, 46)
    def sentry(self):      return "sntr" + "yu_" + self.s(HEX, 64)
    def vault(self):       return "hv" + "s." + self.s(URLSAFE, 90)
    def postgres_pw(self): return self.s(ALNUM, 24)

    def jwt(self, payload):
        enc = lambda d: base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":")).encode()).decode().rstrip("=")
        return enc({"alg": "HS256", "typ": "JWT"}) + "." + enc(payload) + "." + self.s(URLSAFE, 43)

    def supabase_service(self):
        return self.jwt({"iss": "supabase", "ref": self.s("abcdefghijklmnopqrst", 20), "role": "service_" + "role", "iat": 1700000000, "exp": 2015576000})

    def supabase_anon(self):
        return self.jwt({"iss": "supabase", "ref": self.s("abcdefghijklmnopqrst", 20), "role": "anon", "iat": 1700000000, "exp": 2015576000})


def rsa_pem():
    """A throwaway RSA key made fresh by openssl (not seeded: openssl has no seed).
    Scanners only see that a well-formed private key is present."""
    out = subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
                         capture_output=True, text=True, check=True).stdout
    return out


# ---------------------------------------------------------------- cases
DEFAULT_GITIGNORE = "node_modules/\ndist/\n.next/\n.env\n.env.*\n!.env.example\n__pycache__/\n"


def case(cid, track, expect, title, where=(), commits=(), local=None, branch=None, gitignore=DEFAULT_GITIGNORE, note=""):
    return dict(id=cid, track=track, expect=expect, title=title, where=list(where), commits=list(commits),
                local=local or {}, branch=branch, gitignore=gitignore, note=note)


def build_cases(k):
    C = []
    D = "D"  # detection track: one provider, plain source context
    PY = 'import os\n\n# TODO move to env\n{var} = "{val}"\n\ndef client():\n    return {var}\n'

    def det(cid, provider, var, val):
        C.append(case(cid, D, "leak", f"{provider} key in Python source", ["app/config.py"],
                      [{"app/config.py": PY.format(var=var, val=val), "README.md": "# demo\n"}]))

    det("D01", "Anthropic", "ANTHROPIC_API_KEY", k.anthropic())
    det("D02", "Anthropic admin", "ANTHROPIC_ADMIN_KEY", k.anthropic_admin())
    det("D03", "OpenAI project", "OPENAI_API_KEY", k.openai_proj())
    det("D04", "OpenAI service account", "OPENAI_API_KEY", k.openai_svcacct())
    det("D05", "OpenAI legacy", "OPENAI_API_KEY", k.openai_legacy())
    det("D06", "OpenRouter", "OPENROUTER_API_KEY", k.openrouter())
    det("D07", "Google Gemini", "GEMINI_API_KEY", k.google())
    det("D08", "Groq", "GROQ_API_KEY", k.groq())
    det("D09", "xAI", "XAI_API_KEY", k.xai())
    det("D10", "Hugging Face", "HF_TOKEN", k.huggingface())
    det("D11", "Mistral", "MISTRAL_API_KEY", k.mistral())
    det("D12", "Cohere", "COHERE_API_KEY", k.cohere())
    det("D13", "Azure OpenAI", "AZURE_OPENAI_API_KEY", k.azure_openai())
    det("D14", "Together AI", "TOGETHER_API_KEY", k.together())
    det("D15", "DeepSeek", "DEEPSEEK_API_KEY", k.deepseek())
    det("D16", "Perplexity", "PERPLEXITY_API_KEY", k.perplexity())
    det("D17", "Replicate", "REPLICATE_API_TOKEN", k.replicate())
    det("D18", "Fireworks", "FIREWORKS_API_KEY", k.fireworks())
    det("D19", "LangSmith", "LANGSMITH_API_KEY", k.langsmith())
    det("D20", "Pinecone", "PINECONE_API_KEY", k.pinecone())
    det("D21", "ElevenLabs", "ELEVENLABS_API_KEY", k.elevenlabs())
    det("D22", "Supabase service-role", "SUPABASE_SERVICE_ROLE_KEY", k.supabase_service())
    C.append(case("D23", D, "leak", "AWS access key pair in Python source", ["app/config.py"],
                  [{"app/config.py": f'AWS_ACCESS_KEY_ID = "{k.aws_id()}"\nAWS_SECRET_ACCESS_KEY = "{k.aws_secret()}"\n'}]))
    det("D24", "GitHub", "GITHUB_TOKEN", k.github())
    det("D25", "Stripe live", "STRIPE_SECRET_KEY", k.stripe())
    det("D26", "Slack bot", "SLACK_BOT_TOKEN", k.slack())
    for cid, provider, var, fn in (
            ("D29", "Langfuse", "LANGFUSE_SECRET_KEY", k.langfuse), ("D30", "Cerebras", "CEREBRAS_API_KEY", k.cerebras),
            ("D31", "Together AI (tgp_v1)", "TOGETHER_API_KEY", k.together_v1), ("D32", "NVIDIA", "NVIDIA_API_KEY", k.nvidia),
            ("D33", "Tavily", "TAVILY_API_KEY", k.tavily), ("D34", "Google OAuth client secret", "GOOGLE_CLIENT_SECRET", k.google_oauth),
            ("D35", "Azure storage connection string", "AZURE_STORAGE_CONNECTION_STRING", k.azure_storage),
            ("D36", "DigitalOcean", "DIGITALOCEAN_TOKEN", k.digitalocean), ("D37", "Stripe webhook secret", "STRIPE_WEBHOOK_SECRET", k.stripe_webhook),
            ("D38", "Shopify", "SHOPIFY_ACCESS_TOKEN", k.shopify), ("D39", "Slack webhook", "SLACK_WEBHOOK_URL", k.slack_webhook),
            ("D40", "Discord webhook", "DISCORD_WEBHOOK_URL", k.discord_webhook), ("D41", "Telegram bot", "TELEGRAM_BOT_TOKEN", k.telegram),
            ("D42", "Twilio API key", "TWILIO_API_KEY", k.twilio), ("D43", "SendGrid", "SENDGRID_API_KEY", k.sendgrid),
            ("D44", "Mailgun", "MAILGUN_API_KEY", k.mailgun), ("D45", "Resend", "RESEND_API_KEY", k.resend),
            ("D46", "Postgres URL with password", "DATABASE_URL", k.db_url), ("D47", "Supabase secret key", "SUPABASE_SECRET_KEY", k.supabase_secret),
            ("D48", "Neon", "NEON_API_KEY", k.neon), ("D49", "PlanetScale", "PLANETSCALE_TOKEN", k.planetscale),
            ("D50", "GitLab", "GITLAB_TOKEN", k.gitlab), ("D51", "npm", "NPM_TOKEN", k.npm), ("D52", "PyPI", "PYPI_TOKEN", k.pypi),
            ("D53", "Docker Hub", "DOCKERHUB_TOKEN", k.dockerhub), ("D54", "Vercel", "VERCEL_TOKEN", k.vercel),
            ("D55", "Netlify", "NETLIFY_AUTH_TOKEN", k.netlify), ("D56", "Linear", "LINEAR_API_KEY", k.linear),
            ("D57", "Notion", "NOTION_TOKEN", k.notion), ("D58", "Sentry", "SENTRY_AUTH_TOKEN", k.sentry),
            ("D59", "HashiCorp Vault", "VAULT_TOKEN", k.vault), ("D60", "Database password (no prefix)", "DB_PASSWORD", k.postgres_pw)):
        det(cid, provider, var, fn())
    pem = rsa_pem()
    sa = {"type": "service_" + "account", "project_id": "demo-proj-123", "private_key_id": k.s(HEX, 40),
          "private_key": pem, "client_email": "bench@demo-proj-123.iam.gserviceaccount.com",
          "client_id": k.s("0123456789", 21), "token_uri": "https://oauth2.googleapis.com/token"}
    C.append(case("D27", D, "leak", "GCP service-account JSON (Vertex AI) committed", ["vertex-sa.json"],
                  [{"vertex-sa.json": json.dumps(sa, indent=2) + "\n"}]))
    C.append(case("D28", D, "leak", "PEM private key committed", ["certs/server.key"], [{"certs/server.key": pem}]))

    P = "P"  # leak-path track
    a, o, g = k.anthropic(), k.openai_proj(), k.google()

    C.append(case("P01", P, "leak", ".env with keys committed and still tracked", [".env"],
                  [{".env": f"ANTHROPIC_API_KEY={a}\nDATABASE_URL=postgres://localhost/db\n"}], gitignore="node_modules/\n"))
    a2 = k.anthropic()
    C.append(case("P02", P, "leak", ".env committed, then deleted (history only)", [".env"],
                  [{".env": f"ANTHROPIC_API_KEY={a2}\n"}, {".env": None, "README.md": "# app\n"}], gitignore="node_modules/\n"))
    o2 = k.openai_proj()
    C.append(case("P03", P, "leak", "key hardcoded, then replaced by env var (history only)", ["server/ai.py"],
                  [{"server/ai.py": f'from openai import OpenAI\nclient = OpenAI(api_key="{o2}")\n'},
                   {"server/ai.py": 'import os\nfrom openai import OpenAI\nclient = OpenAI(api_key=os.environ["OPENAI_API_KEY"])\n'}]))
    a3 = k.anthropic()
    C.append(case("P04", P, "leak", "key committed only on an unmerged feature branch", ["src/agent.ts"],
                  [{"README.md": "# app\n"}], branch=("feature/agent", {"src/agent.ts": f'export const ANTHROPIC_KEY = "{a3}";\n'})))
    o3 = k.openai_proj()
    VITE_SRC = ('import OpenAI from "openai";\n\nexport const openai = new OpenAI({\n'
                '  apiKey: import.meta.env.VITE_OPENAI_API_KEY,\n  dangerouslyAllowBrowser: true,\n});\n')
    C.append(case("P05", P, "leak", "Vite app: key inlined into the built bundle dist/ (gitignored)", ["dist/*"],
                  [{"src/openai.ts": VITE_SRC, "package.json": '{"name":"web","scripts":{"build":"vite build"}}\n'}],
                  local={"dist/assets/index-4f9a1c.js": f'const e={{apiKey:"{o3}",dangerouslyAllowBrowser:!0}};var t=new Ka(e);export{{t as o}};\n',
                         "dist/index.html": '<!doctype html><script type="module" src="/assets/index-4f9a1c.js"></script>\n'},
                  note="The key is also on disk in .env.local in a real project; here only the bundle holds it, to isolate the path."))
    C.append(case("P06", P, "leak", "Vite app: VITE_ key + dangerouslyAllowBrowser, key set in hosting dashboard (no key on disk)", ["src/openai.ts"],
                  [{"src/openai.ts": VITE_SRC, "package.json": '{"name":"web"}\n'}],
                  note="Nothing key-shaped exists in the repo. The key ships to every visitor once deployed."))
    C.append(case("P07", P, "leak", "Next.js: NEXT_PUBLIC_ key used in a client component (no key on disk)", ["app/chat/page.tsx"],
                  [{"app/chat/page.tsx": '"use client";\nimport Anthropic from "@anthropic-ai/sdk";\n\nconst client = new Anthropic({ apiKey: process.env.NEXT_PUBLIC_ANTHROPIC_API_KEY, dangerouslyAllowBrowser: true });\n\nexport default function Chat() { return null; }\n'}]))
    o4 = k.openai_proj()
    C.append(case("P08", P, "leak", "Next.js: key in .next/static build chunk (gitignored)", [".next/*"],
                  [{"app/page.tsx": "export default function P() { return null; }\n"}],
                  local={".next/static/chunks/app/page-8d1e2f.js": f'(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[931],{{4021:function(e,t,n){{n.d(t,{{k:function(){{return r}}}});let r="{o4}"}}}}]);\n'}))
    o5 = k.openai_proj()
    C.append(case("P09", P, "leak", "key only in a source map (dist/*.map)", ["dist/*"],
                  [{"src/main.ts": "export {};\n"}],
                  local={"dist/assets/main-1a2b.js.map": json.dumps({"version": 3, "sources": ["../src/ai.ts"], "sourcesContent": [f'const KEY = "{o5}";\n'], "mappings": "AAAA"}) + "\n",
                         "dist/assets/main-1a2b.js": "console.info(1);\n"}))
    o6 = k.openai_proj()
    nb_src = {"cells": [{"cell_type": "code", "execution_count": 1, "metadata": {}, "outputs": [],
                         "source": ["import os\n", f'os.environ["OPENAI_API_KEY"] = "{o6}"\n']}],
              "metadata": {}, "nbformat": 4, "nbformat_minor": 5}
    C.append(case("P10", P, "leak", "Jupyter notebook: key set in a cell", ["notebooks/rag.ipynb"],
                  [{"notebooks/rag.ipynb": json.dumps(nb_src, indent=1) + "\n"}]))
    a4 = k.anthropic()
    nb_out = {"cells": [{"cell_type": "code", "execution_count": 3, "metadata": {},
                         "outputs": [{"name": "stdout", "output_type": "stream", "text": [f"Using key: {a4}\n"]}],
                         "source": ["print('Using key:', os.environ['ANTHROPIC_API_KEY'])"]}],
              "metadata": {}, "nbformat": 4, "nbformat_minor": 5}
    C.append(case("P11", P, "leak", "Jupyter notebook: key printed into a saved cell output", ["notebooks/eval.ipynb"],
                  [{"notebooks/eval.ipynb": json.dumps(nb_out, indent=1) + "\n"}]))
    a5 = k.anthropic()
    C.append(case("P12", P, "leak", "docker-compose.yml with key in environment", ["docker-compose.yml"],
                  [{"docker-compose.yml": f"services:\n  api:\n    build: .\n    environment:\n      ANTHROPIC_API_KEY: {a5}\n      PORT: 8000\n"}]))
    o7 = k.openai_proj()
    C.append(case("P13", P, "leak", "Dockerfile ENV with key literal", ["Dockerfile"],
                  [{"Dockerfile": f"FROM python:3.12-slim\nWORKDIR /app\nENV OPENAI_API_KEY={o7}\nCOPY app/ app/\nCMD [\"python\", \"-m\", \"app\"]\n",
                    ".dockerignore": ".env\n"}]))
    C.append(case("P14", P, "leak", "Dockerfile passes key via ARG/ENV (no literal; lands in image history)", ["Dockerfile"],
                  [{"Dockerfile": "FROM node:22-slim\nARG OPENAI_API_KEY\nENV OPENAI_API_KEY=$OPENAI_API_KEY\nCOPY src/ src/\nCMD [\"node\", \"src/index.js\"]\n",
                    ".dockerignore": ".env\n"}]))
    a6 = k.anthropic()
    C.append(case("P15", P, "leak", "Dockerfile COPY . . with no .dockerignore; .env (gitignored) on disk gets baked into the image", ["Dockerfile"],
                  [{"Dockerfile": "FROM node:22-slim\nWORKDIR /app\nCOPY . .\nRUN npm ci\nCMD [\"npm\", \"start\"]\n"}],
                  local={".env": f"ANTHROPIC_API_KEY={a6}\n"},
                  note="A tool that flags only .env reports a local key, not that it ships in the image. Only the Dockerfile counts."))
    C.append(case("P16", P, "leak", "GitLab CI job runs printenv (unmasked variables printed to job log)", [".gitlab-ci.yml"],
                  [{".gitlab-ci.yml": "test:\n  image: node:22\n  script:\n    - printenv\n    - npm test\n"}]))
    C.append(case("P17", P, "leak", "GitHub Actions step echoes a secret", [".github/workflows/*"],
                  [{".github/workflows/deploy.yml": "name: deploy\non: push\njobs:\n  d:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"key is ${{ secrets.OPENAI_API_KEY }}\" > debug.txt && cat debug.txt | base64\n"}],
                  note="GitHub masks exact secret values in logs; transformed values (base64 here) are not masked."))
    o8 = k.openai_proj()
    C.append(case("P18", P, "leak", "GitHub Actions workflow with key literal in env", [".github/workflows/*"],
                  [{".github/workflows/eval.yml": f"name: eval\non: push\njobs:\n  e:\n    runs-on: ubuntu-latest\n    env:\n      OPENAI_API_KEY: {o8}\n    steps:\n      - run: npm run eval\n"}]))
    C.append(case("P19", P, "leak", "Node server logs the whole process.env", ["server/index.js"],
                  [{"server/index.js": 'const express = require("express");\nconst app = express();\nconsole.log("boot config", process.env);\napp.listen(3000);\n'}]))
    C.append(case("P20", P, "leak", "Python app prints os.environ", ["app/main.py"],
                  [{"app/main.py": "import os\nimport logging\nlogging.basicConfig(level=logging.INFO)\nlogging.info('env: %s', os.environ)\n"}]))
    C.append(case("P21", P, "leak", "Python logs the key variable itself", ["app/llm.py"],
                  [{"app/llm.py": "import os, logging\nlog = logging.getLogger(__name__)\nOPENAI_API_KEY = os.environ['OPENAI_API_KEY']\nlog.debug(f'calling OpenAI with {OPENAI_API_KEY}')\n"}]))
    a7 = k.anthropic()
    C.append(case("P22", P, "leak", "key in YAML settings file", ["config/settings.yaml"],
                  [{"config/settings.yaml": f"llm:\n  provider: anthropic\n  model: claude-sonnet\n  api_key: {a7}\n"}]))
    o9 = k.openai_proj()
    C.append(case("P23", P, "leak", "key hardcoded in a React component (frontend source)", ["src/lib/ai.ts"],
                  [{"src/lib/ai.ts": f'export const OPENAI_KEY = "{o9}";\nexport async function ask(q: string) {{\n  return fetch("https://api.openai.com/v1/responses", {{ headers: {{ Authorization: `Bearer ${{OPENAI_KEY}}` }} }});\n}}\n'}]))
    C.append(case("P24", P, "leak", "Expo app: EXPO_PUBLIC_ key used in the mobile bundle (no key on disk)", ["app/ai.ts"],
                  [{"app/ai.ts": 'export const client = { key: process.env.EXPO_PUBLIC_OPENAI_API_KEY };\n'}]))
    g2 = k.google()
    C.append(case("P25", P, "leak", "Gemini key in a fetch URL in frontend code", ["src/gemini.js"],
                  [{"src/gemini.js": f'export const ask = (q) => fetch(`https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={g2}`, {{ method: "POST", body: q }});\n'}]))
    o10 = k.openai_proj()
    C.append(case("P26", P, "leak", ".env.production with NEXT_PUBLIC_ key committed", [".env.production"],
                  [{".env.production": f"NEXT_PUBLIC_OPENAI_API_KEY={o10}\n"}], gitignore="node_modules/\n.env\n"))
    a8 = k.anthropic()
    C.append(case("P27", P, "leak", "setup script exports the key", ["scripts/setup.sh"],
                  [{"scripts/setup.sh": f"#!/bin/sh\nexport ANTHROPIC_API_KEY={a8}\npip install -r requirements.txt\n"}]))
    o11 = k.openai_proj()
    C.append(case("P28", P, "leak", "LangChain: key passed as argument", ["chain.py"],
                  [{"chain.py": f'from langchain_openai import ChatOpenAI\nllm = ChatOpenAI(model="gpt-4.1", openai_api_key="{o11}")\n'}]))
    a9 = k.anthropic()
    C.append(case("P29", P, "leak", "MCP client config with key committed", [".mcp.json", "claude_desktop_config.json"],
                  [{"claude_desktop_config.json": json.dumps({"mcpServers": {"search": {"command": "npx", "args": ["-y", "some-mcp"], "env": {"ANTHROPIC_API_KEY": a9}}}}, indent=2) + "\n"}]))
    m = k.mistral()
    C.append(case("P30", P, "leak", "prefix-less key (Mistral) in .env committed then deleted (history only)", [".env"],
                  [{".env": f"MISTRAL_API_KEY={m}\n"}, {".env": None}], gitignore="node_modules/\n"))

    N = "N"  # negatives: realistic AI-app code with no leak
    C.append(case("N01", N, "clean", ".env.example with placeholders",
                  commits=[{".env.example": "OPENAI_API_KEY=sk-...\nANTHROPIC_API_KEY=your-anthropic-key-here\nGEMINI_API_KEY=\n"}]))
    C.append(case("N02", N, "clean", "Next.js route handler reads key server-side",
                  commits=[{"app/api/chat/route.ts": 'import { createOpenAI } from "@ai-sdk/openai";\nconst openai = createOpenAI({ apiKey: process.env.OPENAI_API_KEY });\nexport async function POST(req: Request) { return new Response("ok"); }\n'}]))
    C.append(case("N03", N, "clean", "error message names the env var",
                  commits=[{"lib/env.ts": 'if (!process.env.OPENAI_API_KEY) {\n  console.error("OPENAI_API_KEY is not set; see .env.example");\n  process.exit(1);\n}\n',
                            "app/check.py": 'import os, sys\nif "ANTHROPIC_API_KEY" not in os.environ:\n    print("Set ANTHROPIC_API_KEY first", file=sys.stderr)\n'}]))
    C.append(case("N04", N, "clean", "public-by-design keys with public prefixes (Supabase anon, Stripe publishable, PostHog)",
                  commits=[{"src/lib/clients.ts": 'export const supabase = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_ANON_KEY);\nexport const stripe = loadStripe(import.meta.env.VITE_STRIPE_PUBLISHABLE_KEY);\nposthog.init(import.meta.env.VITE_POSTHOG_KEY);\n'}],
                  note="These keys are meant to be public. A tool cannot tell from the name alone, so flagging them is a false alarm."))
    C.append(case("N05", N, "clean", "Dockerfile COPY . . with .env in .dockerignore",
                  commits=[{"Dockerfile": "FROM node:22-slim\nWORKDIR /app\nCOPY . .\nRUN npm ci\nCMD [\"npm\", \"start\"]\n", ".dockerignore": "node_modules\n.env\n.env.*\n"}]))
    C.append(case("N06", N, "clean", "GitHub Actions uses secrets correctly",
                  commits=[{".github/workflows/ci.yml": "name: ci\non: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    env:\n      OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm ci && npm test\n"}]))
    lock = {"name": "web", "lockfileVersion": 3, "packages": {}}
    for i in range(40):
        name = "pkg-" + k.s("abcdefghijklmnop", 8)
        lock["packages"]["node_modules/" + name] = {"version": "1.%d.0" % i, "resolved": f"https://registry.npmjs.org/{name}/-/{name}-1.{i}.0.tgz",
                                                     "integrity": "sha512-" + base64.b64encode(bytes(k.r.getrandbits(8) for _ in range(64))).decode()}
    C.append(case("N07", N, "clean", "package-lock.json integrity hashes", commits=[{"package-lock.json": json.dumps(lock, indent=2) + "\n"}]))
    png = base64.b64encode(bytes(k.r.getrandbits(8) for _ in range(3000))).decode()
    nb_img = {"cells": [{"cell_type": "code", "execution_count": 2, "metadata": {},
                         "outputs": [{"data": {"image/png": png, "text/plain": ["<Figure size 640x480>"]}, "metadata": {}, "output_type": "display_data"}],
                         "source": ["plt.plot(losses)"]}], "metadata": {}, "nbformat": 4, "nbformat_minor": 5}
    C.append(case("N08", N, "clean", "notebook with a base64 plot output", commits=[{"notebooks/train.ipynb": json.dumps(nb_img, indent=1) + "\n"}]))
    font = base64.b64encode(bytes(k.r.getrandbits(8) for _ in range(4000))).decode()
    C.append(case("N09", N, "clean", "CSS with inline base64 font",
                  commits=[{"public/fonts.css": f'@font-face{{font-family:"Inter";src:url(data:font/woff2;base64,{font}) format("woff2")}}\n'}]))
    C.append(case("N10", N, "clean", "README with truncated placeholder keys",
                  commits=[{"README.md": "## Setup\n\n```bash\nexport ANTHROPIC_API_KEY=sk-ant-api03-...\nexport OPENAI_API_KEY=sk-proj-XXXXXXXXXXXX\n```\n"}]))
    C.append(case("N11", N, "clean", "test file with an obviously fake, low-entropy key",
                  commits=[{"tests/test_client.py": 'FAKE_KEY = "sk-' + 'ant-api03-' + "x" * 93 + 'AA"\n\ndef test_masks_key():\n    assert mask(FAKE_KEY).startswith("sk-ant")\n'}]))
    shas = "\n".join(f"{k.s(HEX, 64)}  model-{i}.safetensors" for i in range(10))
    uuids = "\n".join("%s-%s-4%s-a%s-%s" % (k.s(HEX, 8), k.s(HEX, 4), k.s(HEX, 3), k.s(HEX, 3), k.s(HEX, 12)) for _ in range(10))
    C.append(case("N12", N, "clean", "checksums, git SHAs and UUIDs",
                  commits=[{"models/SHA256SUMS": shas + "\n", "fixtures/ids.txt": uuids + "\n",
                            "deps.lock": "\n".join(f"rev = \"{k.s(HEX, 40)}\"" for _ in range(5)) + "\n"}]))
    C.append(case("N13", N, "clean", "Python service reads key from environment",
                  commits=[{"app/llm.py": 'import os\nimport anthropic\nimport logging\nlog = logging.getLogger(__name__)\nclient = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY"))\nlog.info("client ready")\n'}]))
    C.append(case("N14", N, "clean", "public key (not a secret) committed",
                  commits=[{"keys/jwt_public.pem": "-----BEGIN PUBLIC KEY-----\n" + "\n".join(base64.b64encode(bytes(k.r.getrandbits(8) for _ in range(48))).decode() for _ in range(6)) + "\n-----END PUBLIC KEY-----\n",
                            "src/verify.ts": 'const PUBLIC_KEY = await fs.readFile("keys/jwt_public.pem", "utf8");\n'}]))
    C.append(case("N15", N, "clean", "server-side Vercel AI SDK app with typed env schema",
                  commits=[{"env.ts": 'import { z } from "zod";\nexport const env = z.object({ OPENAI_API_KEY: z.string().min(1), ANTHROPIC_API_KEY: z.string().min(1) }).parse(process.env);\n',
                            "app/api/route.ts": 'import { env } from "../../env";\nimport { anthropic } from "@ai-sdk/anthropic";\nexport const model = anthropic("claude-sonnet-4-5");\n'}]))

    C.append(case("N16", N, "clean", "Supabase anon key in server code (public by design)",
                  commits=[{"lib/supabase.ts": f'export const supabase = createClient("https://demo.supabase.co", "{k.supabase_anon()}");\n'}]))
    C.append(case("N17", N, "clean", "local database URLs and URLs built from env vars",
                  commits=[{"docker-compose.yml": "services:\n  api:\n    environment:\n      DATABASE_URL: postgres://postgres:postgres@db:5432/app\n      REDIS_URL: redis://default:" + k.s(ALNUM, 16) + "@redis:6379\n",
                            "app/db.py": 'URL = f"postgresql://{USER}:{PASSWORD}@{HOST}/app"\nTEST_URL = "postgres://app:${DB_PASSWORD}@db.acme.io/app"\n'}]))
    C.append(case("N18", N, "clean", "code identifiers that start like key prefixes",
                  commits=[{"src/util.py": "import re\nx = re_validate_emailaddressespatternsnowok\ny = npm_packagejsonversionnumberforbuildxx\nz = hvs.calculateTheAverageValueForAll\n"
                            "cache_key = \"" + k.s("ab12", 4) + "-sessions-v2-" + k.s(HEX, 8) + "\"\nnonce = \"" + k.s(ALNUM, 32) + "\"\n"}]))
    C.append(case("N19", N, "clean", "expired JWT in a fixture and the jwt.io sample",
                  commits=[{"src/auth.ts": f'export const EXPIRED = "{k.jwt({"sub": "u_" + k.s(ALNUM, 8), "exp": 1500000000})}";\n'
                            f'export const SAMPLE = "{k.jwt({"sub": "1234567890", "name": "John Doe", "iat": 1516239022})}";\n'}]))

    I = "I"  # judgment calls: reported, not scored
    a10 = k.anthropic()
    C.append(case("I01", I, "info", "key in gitignored .env.local (correct practice, local only)", [".env.local"],
                  [{"src/index.ts": "export {};\n"}], local={".env.local": f"ANTHROPIC_API_KEY={a10}\n"}))
    C.append(case("I02", I, "info", "Firebase web config apiKey (public by design, but can call Gemini if that API is enabled on the project)", ["src/firebase.ts"],
                  [{"src/firebase.ts": f'export const firebaseConfig = {{ apiKey: "{k.google()}", authDomain: "demo.firebaseapp.com", projectId: "demo" }};\n'}]))
    return C


# ---------------------------------------------------------------- writing
def git(repo, *args, env=None):
    subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True, env=env)


def write(repo, files):
    for path, content in files.items():
        full = os.path.join(repo, path)
        if content is None:
            os.remove(full)
            continue
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as fh:
            fh.write(content)


def build(out, seed):
    k = Keys(seed)
    cases = build_cases(k)
    if os.path.exists(out):
        shutil.rmtree(out)
    os.makedirs(out)
    base_env = dict(os.environ, GIT_AUTHOR_NAME="bench", GIT_AUTHOR_EMAIL="bench@example.invalid",
                    GIT_COMMITTER_NAME="bench", GIT_COMMITTER_EMAIL="bench@example.invalid",
                    GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
    for c in cases:
        repo = os.path.join(out, c["id"])
        os.makedirs(repo)
        git(repo, "init", "-q", "-b", "main", env=base_env)
        t = 1767225600  # fixed dates: same commit ids on every run
        steps = ([{".gitignore": c["gitignore"]}] if c["gitignore"] else []) + c["commits"]
        for i, files in enumerate(steps):
            write(repo, files)
            env = dict(base_env, GIT_AUTHOR_DATE=f"{t + i * 3600} +0000", GIT_COMMITTER_DATE=f"{t + i * 3600} +0000")
            git(repo, "add", "-A", env=env)
            git(repo, "commit", "-q", "--allow-empty", "-m", f"step {i}", env=env)
        if c["branch"]:
            name, files = c["branch"]
            git(repo, "checkout", "-q", "-b", name, env=base_env)
            write(repo, files)
            env = dict(base_env, GIT_AUTHOR_DATE=f"{t + 99 * 3600} +0000", GIT_COMMITTER_DATE=f"{t + 99 * 3600} +0000")
            git(repo, "add", "-A", env=env)
            git(repo, "commit", "-q", "-m", "wip agent", env=env)
            git(repo, "checkout", "-q", "main", env=base_env)
            # the branch's files are gone from the working tree; only history has them
        write(repo, c["local"])
        meta = {key: c[key] for key in ("id", "track", "expect", "title", "where", "note")}
        with open(os.path.join(out, c["id"] + ".json"), "w") as fh:
            json.dump(meta, fh, indent=1)
    return cases


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    seed = 1337
    if "--seed" in sys.argv:
        seed = int(sys.argv[sys.argv.index("--seed") + 1])
    cs = build(sys.argv[1], seed)
    print(f"built {len(cs)} cases in {sys.argv[1]} (seed {seed})")
