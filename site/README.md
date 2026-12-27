# Gabriel project website

A dependency-free, static multi-page overview for Gabriel — The Defender.

## Pages

- `/` — project introduction
- `/product.html` — product and in-development capabilities
- `/approach.html` — evidence, scope, privacy and human-oversight principles
- `/workflow.html` — intended investigation flow
- `/project.html` — project status and contribution links

## Local preview

Serve this directory with any static HTTP server, for example:

```sh
cd site
python3 -m http.server 8000
```

Then open `http://localhost:8000`.

## Vercel

Use `site` as the project root directory. No build command or install step is required; the static files can be served directly. Deploy previews first and review them before assigning a production domain.

The GitHub repository is private. Deployment access controls are managed separately by the hosting provider.

## Content note

The pages intentionally describe capabilities as in development and direct readers to the repository for current implementation and release status. Update those statements only when release evidence supports a stronger claim.
