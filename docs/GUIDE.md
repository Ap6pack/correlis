# Correlis user guide

This guide is for anyone who wants to understand or try Correlis, including people who are
new to security tooling. It explains what Correlis is, when it helps, how to run it on your
own computer in a few minutes, how to use every screen, and what to expect from it today.

If you deploy Correlis for a team, read [DEPLOYMENT.md](DEPLOYMENT.md) after this guide. If
you integrate with its API, the [README](../README.md) is the technical reference.

**Contents**

1. [What Correlis is](#1-what-correlis-is)
2. [When to use it, and when not to](#2-when-to-use-it-and-when-not-to)
3. [Words you will see](#3-words-you-will-see)
4. [Try it on your computer](#4-try-it-on-your-computer)
5. [A tour of the screens](#5-a-tour-of-the-screens)
6. [Everyday tasks, step by step](#6-everyday-tasks-step-by-step)
7. [Sending your own data](#7-sending-your-own-data)
8. [What to expect today](#8-what-to-expect-today)
9. [Troubleshooting](#9-troubleshooting)

---

## 1. What Correlis is

Security teams get thousands of separate signals: a scanner says a web server has a
vulnerability, an intrusion-detection system sees an exploit attempt against that server, an
endpoint tool sees a strange program start on it, a login log shows it signing in to a
database. Each signal on its own is easy to miss. Together they tell a story: **someone broke
into the web server and is moving towards the database.**

Correlis puts those signals together into that story and keeps it up to date. It calls the
story an **Attack Scene**: a picture of which machines, accounts, and addresses are involved,
how they are connected, in what order things happened, and how sure we are about each step.

Three things make it different from a pile of alerts:

- **Every conclusion shows its evidence.** For every connection Correlis draws, you can see
  which raw events support it, which rule produced it, and download the original data.
- **It separates what was seen from what was concluded.** A connection that a tool directly
  reported is shown differently from one Correlis worked out with a rule, and people can
  confirm or dispute either.
- **It is predictable.** Correlis uses fixed, published rules, not guesswork or AI. Given the
  same data, it always builds the same scenes, so you can check and reproduce its reasoning.

## 2. When to use it, and when not to

**Use Correlis when** you want to:

- see whether separate alerts are parts of one attack, and how far that attack got;
- investigate an incident with the evidence for each step one click away;
- record decisions ("this is a false positive", "the host is isolated") so the team and the
  audit trail stay in sync;
- give several analysts, possibly from different teams or customers, one shared view, each
  seeing only the organisations they have access to.

**Do not use Correlis as**:

- a log store or search engine for everything you collect (that is a SIEM's job); Correlis
  works from security-relevant events that your tools send it;
- a detection product: it does not watch networks or computers itself; it relies on your
  existing tools to report what they see;
- an automatic responder: it records your decisions, it does not block or isolate anything.

## 3. Words you will see

| Word | Meaning |
| --- | --- |
| **Observation** | One thing a security tool reported, such as "exploit attempt from 203.0.113.44 against web-01 at 14:08". Observations are never changed once received. |
| **Collector** | A tool or connector that sends observations to Correlis, using its own secret token. |
| **Source** | The name of the tool an observation came from, such as `suricata` or `sysmon`. |
| **Entity** | Something observations are about: a server (asset), an IP address, a user, a process, a vulnerability. |
| **Relationship** | A connection between two entities, such as "203.0.113.44 *exploited* web-01". |
| **Observed** relationship | Reported directly by a tool. Shown as a solid grey line. |
| **Derived** (deterministic) relationship | Worked out by a Correlis rule from earlier relationships. Shown as a dashed purple line. |
| **Rule** | A fixed recipe such as "an exploit attempt against something already known to have a vulnerability means it was *exploited*". Today there are three, described in [section 8](#8-what-to-expect-today). |
| **Attack Scene** | The story of one attack: everything connected to one *exploited* relationship, with a state and a timeline. |
| **State** | How far a scene has progressed: **observed** (an exploit was seen), **confirmed** (a compromise was seen), **contained** and **closed** (set by people). |
| **Evidence** | The raw data behind an observation. Correlis checks it has not been altered before letting you download it. |
| **Review** | A person's judgement on a relationship: **confirm**, **reject** (it is wrong), or **suppress** (it is right but expected, such as a sanctioned scanner). |
| **Disputed** | A relationship someone rejected or suppressed. Disputed relationships drop out of scenes. |
| **Withdrawn** | A scene whose starting point was disputed. It is hidden from the list but kept, and comes back if the review changes. |
| **Tenant** | One organisation or customer. Data never crosses between tenants. |
| **Operator** | A person using Correlis. Each operator has a role per tenant. |
| **Role** | **viewer** (read only), **analyst** (viewer plus actions and reviews), **admin** (analyst plus the Admin tab). |
| **Projector / worker** | The background process that turns incoming observations into entities, relationships, and scenes. Changes appear after it runs, usually within seconds. |

## 4. Try it on your computer

This runs a complete Correlis on your own computer with a built-in, made-up example attack. It
takes about five minutes the first time, and nothing leaves your computer.

### What you need

| Tool | Why | How to check |
| --- | --- | --- |
| Python 3.11 or newer | Runs Correlis | `python3 --version` |
| Docker, running | Runs the database | `docker info` (should not print an error) |
| Docker Compose 2.24 or newer | Starts the database container | `docker compose version` |
| Node.js 20 or newer | Builds the web app once | `node --version` |
| `make` and `git` | Run the commands below | `make --version` |

On macOS, Docker Desktop provides Docker. On Windows, use WSL 2 with Docker Desktop and run
the commands inside the WSL terminal.

### Start it

```bash
git clone https://github.com/Ap6pack/correlis.git
cd correlis
make try
```

`make try` installs Correlis into a local folder (`.venv`), starts a database in Docker,
builds the web app, loads the example attack, and starts everything. When it is ready it
prints:

```text
  ✓ Correlis is running.

    Open   http://localhost:8080/app/
    Click  Sign in, then choose Demo Analyst (or Demo Admin to see the Admin tab).
```

Open that address in your browser. Leave the terminal open: Correlis runs as long as it does.

### Stop and start again

- Press **Ctrl+C** in the terminal to stop. Your data is kept. (`make` then prints a line
  ending in `Interrupt`; that is normal.)
- Run `make try` again to start again where you left off.
- To delete everything and start fresh: `docker compose down -v` (this permanently deletes the
  local database), then `make try`.

### About signing in

Real deployments sign people in through the organisation's identity provider (such as Entra
ID, Okta, or Google). On your computer, `make try` starts a small **local test sign-in** page
instead, with two pretend people to choose from. It has no passwords and only works on your
own computer; never use it for a real deployment.

## 5. A tour of the screens

### Sign in and choose a tenant

![The Correlis sign-in page](images/01-sign-in.png)

Click **Sign in**. With `make try`, you then choose who to be:

![The local test sign-in page with Demo Analyst and Demo Admin](images/02-test-sign-in.png)

After signing in you see the tenants you have access to and your role in each. Click
**demo**.

![The tenant list showing the demo tenant](images/03-tenants.png)

### Attack Scenes list

![The scene list with search box and filters](images/04-scene-list.png)

This is your starting point: every attack Correlis has pieced together, with the most recent
activity first.

- **Search** finds scenes involving an entity, by name or identifier: an IP address
  (`203.0.113`), a host (`web-01`), a user. Matching is partial and ignores capitals.
- **State**, **Review**, and **Active from / to** narrow the list. "Review: disputed" shows
  scenes where someone has challenged part of the story.
- **Show withdrawn** includes scenes whose starting point was disputed.
- The filters are part of the page address, so you can bookmark a filtered view or send the
  link to a colleague.
- **Live** keeps the list up to date by itself. "push" means changes arrive instantly;
  "polling" means it checks every few seconds instead.

Click a scene's title to open it.

### Scene detail

![A scene with its attack graph](images/05-scene-detail.png)

The top shows the scene's **state** and the time span of its activity.

**Attack graph.** Boxes are entities, arrows are relationships, laid out left to right in the
order of the attack. Solid grey arrows were reported by tools; dashed purple arrows were
worked out by rules; thick red arrows were disputed by a person. Click any box or arrow for
its details. In the example: an attacker at `203.0.113.44` **exploited** and **compromised**
the Public Web Server, which **has a vulnerability**, and then **moved laterally to** the
production database.

**Timeline.** Each dot is an observation, in time order. Larger dots changed the scene's
state. Diamonds are decisions people made, such as containing the scene; decisions made long
after the attack appear after a "⋯" break so the attack itself stays readable.

![The lower part of a scene: review summary, state history, actions](images/06-scene-detail-lower.png)

- **Analyst review** counts how many of the scene's relationships are confirmed, rejected,
  suppressed, or not yet reviewed.
- **State history** lists every state change, why it happened, who made it, and when.
- **Analyst actions** (analysts and admins only): type a reason, then **Mark contained**,
  **Close scene**, or **Request evidence**. A reason is always required, because every action
  becomes a permanent, attributed record. The state changes when the worker next runs,
  usually within seconds.
- **Relationships**, **Entities**, and **Observations** list everything in the scene; each
  links to its own page. **Action history** shows what people have done and why.

### Relationships

![The relationships list](images/07-relationships.png)

The **Relationships** tab lists every connection Correlis knows about in the tenant, whether
or not it is part of a scene, with its type, how it was found (observed or derived), and its
review status.

![A relationship's detail page with review buttons and its derivation](images/08-relationship-detail.png)

A relationship's page shows:

- **Analyst review**: confirm, reject, or suppress it, with a required reason. Rejecting or
  suppressing a relationship removes it, and anything that depended on it, from scenes;
  disputing the very first step of a scene withdraws the scene.
- **Derivation**: for derived relationships, the rule that produced it, the observation that
  triggered it, and the earlier relationships it relied on ("Supported by").
- **Observations** and **Evidence** behind it, and its **Review history**.

### Evidence

![An evidence page with download button](images/09-evidence.png)

An evidence page shows where a piece of raw data came from, when it was collected, and its
fingerprint (SHA-256). **Download raw evidence** saves the original data as a file. Correlis
re-checks the fingerprint first and refuses to serve data that has changed, and records who
downloaded what. Raw evidence can contain anything an attacker sent, so it is always
downloaded as a file, never opened in the browser.

### Entities

![An entity page with attributes](images/10-entity.png)

An entity's page shows what is known about it (its attributes), the identifiers it is known
by, and every observation that mentions it.

### Admin (admins only)

![The Admin tab](images/11-admin.png)

Sign in as **Demo Admin** to see the **Admin** tab for a tenant:

- **Projectors**: whether the background processing is healthy and caught up, and any
  failures processing this tenant's data.
- **Collectors**: each tool sending data, when it last signed in, its latest event, recent
  failed sign-ins, and its credentials. You can **revoke** a credential or **disable** a
  collector at once, for example if a token leaks.
- **Access**: who can use this tenant and with which role. Grant access to an existing
  operator by their ID, change roles, or revoke access. Correlis refuses any change that would
  leave the tenant with no administrator.
- Every change made here is recorded with who made it and when.

## 6. Everyday tasks, step by step

### Investigate a new scene

1. Open **Attack Scenes**. New activity appears at the top.
2. Open the scene and read the **attack graph** from left to right: where it started, what was
   reached.
3. Check the **timeline** for the order of events and the **state** for how far it got.
4. Click the arrows that matter. On each relationship page, check its **observations** and
   **evidence**. Download evidence if you need the raw data.
5. Record your conclusion: confirm the relationships you verified, and dispute any that are
   wrong (see below).

### Mark an incident contained, then closed

1. On the scene page, type a reason in **Analyst actions**, such as "web-01 isolated from the
   network, ticket INC-1234".
2. Click **Mark contained**. A note confirms it was recorded; the state changes within seconds.
3. When the incident is resolved, type a reason and click **Close scene**.

### Deal with a false positive

1. Open the relationship that is wrong, for example from the scene's attack graph.
2. Type why, then click **Reject** (it is wrong) or **Suppress** (it is real but expected, such
   as an approved penetration test or vulnerability scanner).
3. Within seconds, the scene drops that relationship and anything that depended on it. If it
   was the scene's starting point, the scene is withdrawn from the list.
4. Changed your mind? Click **Confirm** on the same relationship; the scene is restored.

### Give a colleague access

1. Someone with server access creates their operator once (see [DEPLOYMENT.md](DEPLOYMENT.md#bootstrap-the-first-administrator-collectors-and-projections)).
2. As an admin, open **Admin → Access**, enter their operator ID, choose a role, and click
   **Grant**.

### Cut off a compromised collector

1. Open **Admin → Collectors** and find the collector.
2. Click **Revoke** next to the leaked credential, or **Disable collector** to block all of its
   credentials, and confirm. It takes effect on the collector's next request.

## 7. Sending your own data

Correlis does not yet ship ready-made connectors for security products. Your tools, or a small
script, send observations to its API in Correlis's own format. In outline:

1. **Create a collector and a token** for each tool, on the server:

   ```bash
   set -a; . ./.env; set +a                     # load local settings into this terminal
   .venv/bin/correlis-admin collectors create --tenant-id demo --collector-id my-ids \
     --name "My IDS" --source my-ids
   .venv/bin/correlis-admin credentials issue --tenant-id demo --collector-id my-ids --name primary
   ```

   The last command prints a token once. Keep it secret.

2. **Send observations** as JSON. Each observation says who did what to whom, when, how sure
   the tool is, and which raw data it came from. A minimal example:

   ```bash
   curl -X POST http://localhost:8080/api/v1/observations \
     -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
     -d '{
       "id": "my-ids-0001", "tenant_id": "demo", "source": "my-ids",
       "event_time": "2026-07-18T15:00:00Z", "sensor_id": "my-ids:edge-1",
       "event_class": "network_activity", "activity": "exploit_attempt",
       "severity": "high", "confidence": 0.9,
       "subject": {"id": "ip:192.0.2.10", "type": "ip_address", "label": "192.0.2.10"},
       "object": {"id": "asset:web-01", "type": "asset", "label": "Public Web Server"},
       "relationship": "targeted",
       "evidence": [{
         "type": "raw_event", "source": "my-ids", "locator": "my-ids://alerts/0001",
         "sha256": "9f2b8c1e3d4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c"
       }]
     }'
   ```

   Correlis answers `201` with `"disposition": "created"`. In the demo tenant this example
   starts a second Attack Scene within seconds, because `web-01` is already known to have a
   vulnerability.

   Things to know:

   - `tenant_id` and `source` must match the collector.
   - Every observation needs at least one **evidence** entry pointing at the raw data it came
     from, with that data's SHA-256 fingerprint. This is how Correlis keeps every conclusion
     traceable.
   - Observations never change. Sending the same observation again answers `200` with
     `"disposition": "existing"`, so retrying after a network error is always safe.
   - `id`, `ingest_time`, and each evidence entry's `id` and `collected_at` are optional. If
     you leave out `id`, Correlis derives one from the observation's content (it starts with
     `obs-`), so the same observation always gets the same id; two events that are identical
     in every field are treated as one. Left-out times are set when Correlis first receives
     the observation and kept on retries. Send your own `id` if your tool already has one.
   - `outcome` is optional and says what came of the event: `attempted`, `blocked` (stopped or
     failed), `succeeded`, or `unknown`. Send it whenever your tool knows. An event without an
     outcome counts as an attempt, not a success. The example data's tenant still uses the older
     rules, which ignore outcomes; see [section 8](#8-what-to-expect-today).
   - Sending a *different* observation with an `id` that was already used is refused with
     `409`. Give every observation its own `id`.

   The example attack in
   [`scenarios/initial-access-demo/events.jsonl`](../scenarios/initial-access-demo/events.jsonl)
   shows realistic observations of each kind, and the README's
   [ingestion section](../README.md#authenticated-observation-ingestion) has the details.

3. **Upload evidence** (optional) so analysts can download the raw data behind an observation;
   see [Raw evidence content](../README.md#raw-evidence-content).

Scenes appear when the rules find an exploit attempt against something already known to have
a vulnerability. Until then, observations still build entities and relationships, which you
can explore in the **Relationships** tab.

## 8. What to expect today

Correlis is **pre-alpha**: the core works and is tested, but it is young.

- **Three rules.** Scenes are built by three fixed rules:
  1. an exploit attempt (`activity: exploit_attempt`) against something a tool already reported
     as having a vulnerability → **exploited**. This starts a scene and makes it *observed*.
  2. a suspicious program start (`event_class: process_activity` flagged
     `suspicious_child: true`) on a machine the same attacker exploited → **compromised**.
     This makes the scene *confirmed*.
  3. a compromised machine authenticating to another machine → **moved laterally to**.

  Attacks that do not match these, such as phishing with no exploit, do not form scenes yet.
- **Outcomes count only if you choose the newer rules.** Rule set 4 uses the same three rules but
  acts only on events reported with `"outcome": "succeeded"`: a blocked exploit, a blocked
  program, or a failed login never becomes *exploited*, *compromised*, or *moved laterally to*.
  Fewer scenes appear until your tools send outcomes. Rule sets 1 to 3, including the one behind
  the `make try` example, do not look at outcomes, so there a blocked exploit attempt still shows
  as *exploited*. The README explains
  [how to switch](../README.md#outcome-aware-rules).
- **No connectors yet.** You send data in Correlis's format yourself (section 7).
- **No AI.** Nothing is guessed. That keeps results checkable, but Correlis will not spot
  patterns its rules do not describe.
- **Separate names stay separate.** The same machine reported as `web-01` by one tool and as
  `10.0.0.5` by another are two entities; Correlis does not merge them yet.
- **Updates take a few seconds.** Processing runs in the background, so new data and decisions
  appear shortly after they arrive. The page updates by itself.
- **One server.** The documented deployment runs on a single host; see
  [DEPLOYMENT.md](DEPLOYMENT.md) for its limits.

## 9. Troubleshooting

| What you see | What to do |
| --- | --- |
| `make try` says Docker is not running or PostgreSQL is not reachable | Start Docker (`sudo systemctl start docker` on Linux, Docker Desktop on macOS and Windows), wait until it is ready, and run `make try` again. |
| `unknown shorthand flag: 'd' in -d`, or `make try` says Docker Compose is missing or too old | Docker Compose is not installed. If your package manager has no `docker-compose-plugin` ("Unable to locate package"), install Docker's official plugin for your user, with no sudo needed: `mkdir -p ~/.docker/cli-plugins`, then `curl -fSL https://github.com/docker/compose/releases/latest/download/docker-compose-linux-$(uname -m) -o ~/.docker/cli-plugins/docker-compose`, then `chmod +x ~/.docker/cli-plugins/docker-compose`. Check with `docker compose version`. |
| `make try` says port 5432 is already used, or the database "rejected this user or password" (`password authentication failed for user "correlis"`), or `docker ps` shows Correlis's database with an empty PORTS column | Another PostgreSQL installed on your computer is using port 5432. See it with `sudo ss -ltnp 'sport = :5432'`. Either stop it while you use Correlis (`sudo systemctl stop postgresql`), or move Correlis's database to another port and keep the other one: `sed -i 's#@localhost:5432/#@localhost:55432/#' .env && echo CORRELIS_DB_PORT=55432 >> .env`. Then run `docker compose down` and `make try`. |
| `permission denied` talking to Docker | Your user may not use Docker yet: `sudo usermod -aG docker $USER`, then log out and back in. Avoid running `make try` with `sudo`. |
| You ran `make try` with `sudo` once, and now see `Permission denied` or pip warnings such as `Failed to remove contents in a temporary directory` | Files were created as root. Give them back to your user: `sudo chown -R $USER: .venv .env .data web/node_modules web/dist ~/.cache/pip` (ignore "No such file" for any that do not exist), then run `make try` without `sudo`. |
| `Port 8080 ... is already in use` | Another program, or an earlier Correlis, uses that port. Stop it (or close the other terminal running Correlis) and try again. |
| `The web app is not built` | Run `make web-install web-build`. It needs Node.js 20 or newer. |
| The browser says the page cannot be reached | Correlis is not running: check the terminal where you ran `make try`. |
| After signing in: "You have no tenant access yet" | Your operator has no role in any tenant. An admin must grant one (Admin → Access), or with `make try`, sign in as Demo Analyst or Demo Admin. |
| "No Attack Scenes yet" | No exploit of a known vulnerability has been seen yet. Check the Relationships tab: if relationships appear, data is arriving. |
| A scene or state did not change after an action | Wait a few seconds: the worker applies changes in the background. If nothing changes, check **Admin → Projectors** for failures, or `.data/try-worker.log`. |
| A button is greyed out | Actions need a reason first, and only fit some states: a closed scene cannot be closed again. Viewers see no action buttons at all. |
| "Not recorded" after clicking an action | Read the message after it. Usually your sign-in expired (sign out and in again) or your role changed. |
| An address returns "not found" for something that exists | You lack access to that tenant. Correlis answers the same way for "does not exist" and "not allowed", so it never reveals other tenants' data. |

Still stuck? The terminal running `make try`, `.data/try-api.log`, and `.data/try-worker.log`
usually say what went wrong.
