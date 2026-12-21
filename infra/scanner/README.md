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
