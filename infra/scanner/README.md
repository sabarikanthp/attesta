# Exposure scanner image

The exposure scan is optional. Without an image, Attesta deploys as before and the scan stays off.

1. `terraform apply` once (creates the image repository and prints `scanner_repository_url`).
2. Build and push, using a new version tag each time (the repository is immutable):

   ```
   docker build -f infra/scanner/Dockerfile -t <scanner_repository_url>:1 .
   docker push <scanner_repository_url>:1
   ```
3. `terraform apply -var scanner_image_uri=<scanner_repository_url>:1 ...` to create the scanner function and the daily schedule.

The image contains httpx and nuclei at the versions pinned in the Dockerfile (checked against their published checksums) and a copy of the community templates taken at build time. Rebuild with a new tag to refresh them. Attesta runs only templates that pass its check-only filter.

## First run and checks

1. In Settings, switch on **Outside view**. Until it is on, the feeds function skips every run and the feed cards show "Not fetched yet".
2. Fetch the feeds once instead of waiting for the hourly rule (`force` skips the wait). The first run reads the last day of NVD changes; if there are more than one run can read, the response says "more to read next run" and the next hourly run continues from where it stopped.
3. Run a first scan with **Scan now**, or invoke the scanner with `{"mode":"daily"}`. A scan can take several minutes, so give the CLI a long read timeout.

PowerShell strips double quotes from inline JSON. Put the payload in a file and send it as bytes:

```
'{"force":true}' | Set-Content -Encoding ascii payload.json
aws lambda invoke --function-name <prefix>-feeds --payload fileb://payload.json --cli-read-timeout 300 out.json
```

Bash and zsh can pass the JSON inline with `--cli-binary-format raw-in-base64-out`.

## Windows notes

- The image targets x86_64. Build with `--platform linux/amd64` (required on ARM machines).
- On Windows, Docker's credential helper cannot store an ECR login token and fails with "The stub received bad data". Either remove the helper for the session (run Docker from a folder that has no `docker-credential-*` helpers on the PATH, with `DOCKER_CONFIG` pointing at an empty folder), or use a Docker version that stores long tokens.
- Piping `aws ecr get-login-password` into `docker login` is more reliable through `cmd /c "..."` than through the PowerShell pipeline.
- Make sure `aws` is version 2. Version 1 has no `aws sso login`.

## Removing it

`terraform destroy` removes the repository only when it is empty. Delete the pushed images first (`aws ecr batch-delete-image`), or set the repository to force deletion.
