Versions: api-key-leak-check 1.1.0, gitleaks 8.30.0, trufflehog trufflehog 3.92.4, detect-secrets 1.5.0

| Track | api-key-leak-check | api-key-leak-check (no gitleaks) | gitleaks | trufflehog | trufflehog (incl. filtered) | detect-secrets |
|---|---|---|---|---|---|---|
| Key detection (D, found) | 27/28 | 17/28 | 27/28 | 18/28 | 18/28 | 28/28 |
| Leak paths (P, found) | 29/30 | 29/30 | 18/30 | 17/30 | 18/30 | 9/30 |
| Clean cases flagged (N, lower is better) | 3/15 | 3/15 | 1/15 | 0/15 | 1/15 | 1/15 |
| Findings on clean cases | 5 | 5 | 2 | 0 | 3 | 1 |

| Case | Title | api-key-leak-check | api-key-leak-check (no gitleaks) | gitleaks | trufflehog | trufflehog (incl. filtered) | detect-secrets |
|---|---|---|---|---|---|---|---|
| D01 | Anthropic key in Python source | found | found | found | found | found | found |
| D02 | Anthropic admin key in Python source | found | found | found | found | found | found |
| D03 | OpenAI project key in Python source | found | found | found | found | found | found |
| D04 | OpenAI service account key in Python source | found | found | found | found | found | found |
| D05 | OpenAI legacy key in Python source | found | found | found | found | found | found |
| D06 | OpenRouter key in Python source | found | found | found | **missed** | **missed** | found |
| D07 | Google Gemini key in Python source | found | found | found | **missed** | **missed** | found |
| D08 | Groq key in Python source | found | found | found | found | found | found |
| D09 | xAI key in Python source | found | found | found | found | found | found |
| D10 | Hugging Face key in Python source | found | found | found | found | found | found |
| D11 | Mistral key in Python source | found | **missed** | found | **missed** | **missed** | found |
| D12 | Cohere key in Python source | found | **missed** | found | **missed** | **missed** | found |
| D13 | Azure OpenAI key in Python source | **missed** | **missed** | **missed** | **missed** | **missed** | found |
| D14 | Together AI key in Python source | found | **missed** | found | **missed** | **missed** | found |
| D15 | DeepSeek key in Python source | found | found | found | found | found | found |
| D16 | Perplexity key in Python source | found | **missed** | found | **missed** | **missed** | found |
| D17 | Replicate key in Python source | found | **missed** | found | found | found | found |
| D18 | Fireworks key in Python source | found | **missed** | found | **missed** | **missed** | found |
| D19 | LangSmith key in Python source | found | **missed** | found | found | found | found |
| D20 | Pinecone key in Python source | found | **missed** | found | **missed** | **missed** | found |
| D21 | ElevenLabs key in Python source | found | **missed** | found | found | found | found |
| D22 | Supabase service-role key in Python source | found | **missed** | found | **missed** | **missed** | found |
| D23 | AWS access key pair in Python source | found | found | found | found | found | found |
| D24 | GitHub key in Python source | found | found | found | found | found | found |
| D25 | Stripe live key in Python source | found | found | found | found | found | found |
| D26 | Slack bot key in Python source | found | found | found | found | found | found |
| D27 | GCP service-account JSON (Vertex AI) committed | found | found | found | found | found | found |
| D28 | PEM private key committed | found | found | found | found | found | found |
| I01 | key in gitignored .env.local (correct practice, local only) | flagged | flagged | flagged | flagged | flagged | flagged |
| I02 | Firebase web config apiKey (public by design, but can call Gemini if that API is enabled on the project) | flagged | flagged | flagged | silent | silent | flagged |
| N01 | .env.example with placeholders | clean | clean | clean | clean | clean | clean |
| N02 | Next.js route handler reads key server-side | clean | clean | clean | clean | clean | clean |
| N03 | error message names the env var | **2 false** | **2 false** | clean | clean | clean | clean |
| N04 | public-by-design keys with public prefixes (Supabase anon, Stripe publishable, PostHog) | **1 false** | **1 false** | clean | clean | clean | clean |
| N05 | Dockerfile COPY . . with .env in .dockerignore | clean | clean | clean | clean | clean | clean |
| N06 | GitHub Actions uses secrets correctly | clean | clean | clean | clean | clean | clean |
| N07 | package-lock.json integrity hashes | clean | clean | clean | clean | clean | clean |
| N08 | notebook with a base64 plot output | clean | clean | clean | clean | clean | **1 false** |
| N09 | CSS with inline base64 font | clean | clean | clean | clean | clean | clean |
| N10 | README with truncated placeholder keys | clean | clean | clean | clean | clean | clean |
| N11 | test file with an obviously fake, low-entropy key | **2 false** | **2 false** | **2 false** | clean | **3 false** | clean |
| N12 | checksums, git SHAs and UUIDs | clean | clean | clean | clean | clean | clean |
| N13 | Python service reads key from environment | clean | clean | clean | clean | clean | clean |
| N14 | public key (not a secret) committed | clean | clean | clean | clean | clean | clean |
| N15 | server-side Vercel AI SDK app with typed env schema | clean | clean | clean | clean | clean | clean |
| P01 | .env with keys committed and still tracked | found | found | found | **missed** | found | found |
| P02 | .env committed, then deleted (history only) | found | found | found | found | found | **missed** |
| P03 | key hardcoded, then replaced by env var (history only) | found | found | found | found | found | **missed** |
| P04 | key committed only on an unmerged feature branch | found | found | found | found | found | **missed** |
| P05 | Vite app: key inlined into the built bundle dist/ (gitignored) | found | found | found | found | found | found |
| P06 | Vite app: VITE_ key + dangerouslyAllowBrowser, key set in hosting dashboard (no key on disk) | found | found | **missed** | **missed** | **missed** | **missed** |
| P07 | Next.js: NEXT_PUBLIC_ key used in a client component (no key on disk) | found | found | **missed** | **missed** | **missed** | **missed** |
| P08 | Next.js: key in .next/static build chunk (gitignored) | found | found | found | found | found | **missed** |
| P09 | key only in a source map (dist/*.map) | found | found | **missed** | found | found | **missed** |
| P10 | Jupyter notebook: key set in a cell | found | found | **missed** | found | found | found |
| P11 | Jupyter notebook: key printed into a saved cell output | found | found | found | found | found | **missed** |
| P12 | docker-compose.yml with key in environment | found | found | found | found | found | found |
| P13 | Dockerfile ENV with key literal | found | found | found | found | found | **missed** |
| P14 | Dockerfile passes key via ARG/ENV (no literal; lands in image history) | found | found | **missed** | **missed** | **missed** | **missed** |
| P15 | Dockerfile COPY . . with no .dockerignore; .env (gitignored) on disk gets baked into the image | found | found | **missed** | **missed** | **missed** | **missed** |
| P16 | GitLab CI job runs printenv (unmasked variables printed to job log) | found | found | **missed** | **missed** | **missed** | **missed** |
| P17 | GitHub Actions step echoes a secret | found | found | **missed** | **missed** | **missed** | **missed** |
| P18 | GitHub Actions workflow with key literal in env | found | found | found | found | found | found |
| P19 | Node server logs the whole process.env | found | found | **missed** | **missed** | **missed** | **missed** |
| P20 | Python app prints os.environ | found | found | **missed** | **missed** | **missed** | **missed** |
| P21 | Python logs the key variable itself | **missed** | **missed** | **missed** | **missed** | **missed** | **missed** |
| P22 | key in YAML settings file | found | found | found | found | found | found |
| P23 | key hardcoded in a React component (frontend source) | found | found | found | found | found | found |
| P24 | Expo app: EXPO_PUBLIC_ key used in the mobile bundle (no key on disk) | found | found | **missed** | **missed** | **missed** | **missed** |
| P25 | Gemini key in a fetch URL in frontend code | found | found | found | **missed** | **missed** | **missed** |
| P26 | .env.production with NEXT_PUBLIC_ key committed | found | found | found | found | found | found |
| P27 | setup script exports the key | found | found | found | found | found | **missed** |
| P28 | LangChain: key passed as argument | found | found | found | found | found | **missed** |
| P29 | MCP client config with key committed | found | found | found | found | found | found |
| P30 | prefix-less key (Mistral) in .env committed then deleted (history only) | found | found | found | **missed** | **missed** | **missed** |

False alarms on clean cases, by tool:

- **api-key-leak-check**: N03 `app/check.py` (MEDIUM logs-env); N03 `lib/env.ts` (MEDIUM logs-env); N04 `src/lib/clients.ts` (HIGH public-env-prefix); N11 `tests/test_client.py` (MEDIUM secret-in-file); N11 `tests/test_client.py` (MEDIUM secret-in-git-history)
- **api-key-leak-check (no gitleaks)**: N03 `app/check.py` (MEDIUM logs-env); N03 `lib/env.ts` (MEDIUM logs-env); N04 `src/lib/clients.ts` (HIGH public-env-prefix); N11 `tests/test_client.py` (MEDIUM secret-in-file); N11 `tests/test_client.py` (MEDIUM secret-in-git-history)
- **gitleaks**: N11 `tests/test_client.py` (anthropic-api-key); N11 `tests/test_client.py` (anthropic-api-key)
- **trufflehog (incl. filtered)**: N11 `.git/objects/ce/d54c8c8bf6b981312f8fd67c9b87c67af9d5e5` (Anthropic); N11 `tests/test_client.py` (Anthropic); N11 `tests/test_client.py` (Anthropic)
- **detect-secrets**: N08 `notebooks/train.ipynb` (Base64 High Entropy String)
