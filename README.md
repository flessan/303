# 303 Fieldkit

A local-first research and reporting workspace for the **IMPHNEN Hackathon: Berantas Web Ilegal di Indo**.

303 Fieldkit helps participants turn public leads into carefully reviewed URL submissions. It is a preparation tool, not a takedown service or an automated verdict engine.

## Features

- Paste one URL/domain per line and validate it against the published competition constraints.
- Normalize URLs and detect duplicates inside the current browser workspace.
- Categorize leads and record a public source plus observable evidence.
- Generate a cautious AI-review prompt to use with a model of your choice.
- Export reviewed candidates in batches of up to 20 URLs.
- Download CSV records or a JSON backup.
- Store records locally in the browser. No account or backend is required.

## Important limitations

- No crawling, automatic fetching, port scanning, probing, exploitation, or interaction with candidate websites.
- No automatic claim that a site is illegal. AI is a research aid; the participant is responsible for evidence, and the organizer decides entry validity.
- No automatic submission. Export a batch, inspect it, then submit manually through the official IMPHNEN form.
- Duplicate detection is local only. It cannot see entries claimed by other teams. Check the official form immediately before submitting.
- Do not store personal data, credentials, private conversations, or sensitive information in notes.

## Run locally

This is a dependency-free static web app.

~~~bash
git clone https://github.com/flessan/303.git
cd 303
python -m http.server 4173
~~~

Open http://localhost:4173.

To deploy, enable **Settings → Pages → Build and deployment → GitHub Actions**. The workflow in .github/workflows/pages.yml publishes the repository root.

## Competition rule alignment

The normalizer follows the published rules checked on 2 December 2026:

- HTTP or HTTPS only. A scheme is added as HTTPS when a bare domain is pasted.
- Reject credentials, explicit ports, IP addresses, localhost, and URLs longer than 300 characters.
- Duplicate key removes the scheme, leading www., hostname casing differences, query string, fragment, and trailing slash.
- Path remains significant and case-sensitive.
- Bulk export is split into groups of no more than 20 URLs.

Rules can change. Re-check the official page before the event.

## Links

- Hackathon overview: https://imphnen.dev/hackaton-anti-judol
- Official rules and FAQ: https://imphnen.dev/hackaton-anti-judol/info
- Schedule: https://imphnen.dev/hackaton-anti-judol/jadwal
- Repository: https://github.com/flessan/303

## Privacy

Candidate records are stored in this browser's local storage. Clearing browser site data may erase the workspace. Export a backup regularly. No analytics, telemetry, or third-party scripts are included.

## License

No license has been added yet. All rights remain with the repository owner until a license is chosen.
