# Example · Protect a report after sign-in

This example belongs in a Go application. It shows the checks that remain after authkit returns an identity. The example assumes the app has authenticated the current request, checked that the account is active, and derived a credential limit from a valid session or token.

A report belongs to a workspace. Viewers can read it. Editors can also change it. A read-only key must never edit, even when its owner is an editor.

```go
type action string

const (
    readReport action = "report.read"
    editReport action = "report.edit"
)

var roleGrants = map[string]map[action]bool{
    "viewer": {readReport: true},
    "editor": {readReport: true, editReport: true},
}

type actor struct {
    userID string
    limit  map[action]bool
}

type reportAccess interface {
    RoleForReport(ctx context.Context, userID, reportID string) (string, error)
}

type authorizedReport struct {
    id string
    op action
}

var errDenied = errors.New("report access denied")

func authorizeReport(ctx context.Context, db reportAccess, who actor, id string, op action) (authorizedReport, error) {
    if who.userID == "" || id == "" || !who.limit[op] {
        return authorizedReport{}, errDenied
    }
    role, err := db.RoleForReport(ctx, who.userID, id)
    if err != nil {
        return authorizedReport{}, err
    }
    if !roleGrants[role][op] {
        return authorizedReport{}, errDenied
    }
    return authorizedReport{id: id, op: op}, nil
}
```

RoleForReport joins the report to its actual workspace and the user's current membership. An absent membership yields an empty role. A storage failure yields an error. The caller builds the limit from server-side facts. A browser session may carry both actions. An API key carries only its permitted subset. A missing limit denies everything.

For a mutation, pass the same transaction to authorization and the write. Use appropriate locks or a conditional write to preserve the decision through commit. Accept only a handle for the required operation and reject a zero handle. For a list, filter in the database and test that results agree with individual read checks. Never call this function once per row.

This example omits account lookup, credential verification, persistence, and application-specific role hierarchies. Keep those decisions in the application. A permission engine is worth considering when it removes substantial code or lets operators manage rules they otherwise cannot change.
