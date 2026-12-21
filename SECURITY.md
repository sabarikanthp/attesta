# Security policy

Attesta runs in your own AWS account, reads security findings and calls AI models, so security reports are taken seriously. It is a personal open-source project maintained on a best-effort basis: there is no guaranteed response time.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's private reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Describe what you did, what you expected and what happened. Do not include real account numbers, access keys, tokens or real findings; made-up examples are enough.

If private reporting is not available to you, open an issue that says only that you have a security report and no details, and the maintainer will arrange a private channel.

## In scope

The code and infrastructure in this repository: the CLI, the Lambda handlers, the Terraform, the script validator, and the report renderer. Examples: a way to make a generated script run unintended commands, prompt text that escapes its data block, an injection in the HTML report, or an IAM policy that is broader than documented. For the optional outside view: a way to make the scanner probe a host outside the account's own assets, a template or feed entry that gets past the check-only filter, or feed content that escapes its data block.

## Not in scope

- Anyone with administrator access to your own AWS account being able to see your findings.
- Problems in AWS, Bedrock or GitHub themselves; report those to the provider.
- Model-written fixes being wrong. Attesta validates what it can and requires human approval; review every change before applying it.
