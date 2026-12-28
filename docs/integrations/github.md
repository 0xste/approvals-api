# GitHub deployments

## Where to check
| Option | Can a workflow author skip it? | Limits |
|---|---|---|
| [Custom deployment protection rule](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/create-custom-protection-rules), a GitHub App **(chosen)** | No, once the environment requires it | Public preview. On Free, Pro and Team, public repositories only |
| A step in the job | Yes: edit the workflow | A convenience, not a control |

Turn off "allow administrators to bypass" on the environment, or admins can force a deploy.

## Flow
1. A workflow or a person requests approval: resource `github://owner/repo/environments/prod`, action
   `deploy`, parameter `sha`, subject the job's
   [OIDC](https://docs.github.com/en/actions/reference/security/oidc) `sub`
   (`repo:owner/repo:environment:prod`), audience the App.
2. People decide.
3. A job enters the environment and GitHub calls the App, which takes the repository, environment and
   commit from GitHub's payload and calls `Verify`.
4. The App approves or rejects the deployment through GitHub's API, saying why.

The App must check the webhook signature. Workflows request approvals with their OIDC token, so no
secret is stored in GitHub. To confirm when building: the subject format for newer repositories, which
include numeric ids.

```gherkin
Scenario: An approved commit deploys
  Given an approval to deploy commit "abc" to "prod"
  When a job deploys commit "abc" to "prod"
  Then GitHub is told "approved"

Scenario: Another commit does not
  Given an approval to deploy commit "abc" to "prod"
  When a job deploys commit "def" to "prod"
  Then GitHub is told "rejected"

Scenario: The service is down
  When a job deploys and the approvals service does not answer
  Then GitHub is not told "approved"
```
