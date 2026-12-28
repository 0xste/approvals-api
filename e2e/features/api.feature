Feature: Approvals API over HTTP

  Scenario Outline: Endpoints that are not built yet say so
    When a client sends <verb> "<path>"
    Then the response status is 501
    And the response mentions "method <method> not implemented"

    Examples:
      | verb | path                     | method               |
      | GET  | /api/v1/user             | GetUser              |
      | POST | /api/v1/user             | CreateUser           |
      | GET  | /api/v1/role             | GetRoles             |
      | POST | /api/v1/role             | CreateRole           |
      | GET  | /api/v1/role-assignments | GetRoleAssignments   |
      | POST | /api/v1/role-assignments | CreateRoleAssignment |
      | GET  | /api/v1/function         | GetFunctions         |
      | POST | /api/v1/function         | CreateFunction       |
      | POST | /api/v1/approvals        | CreateApproval       |
      | POST | /api/v1/approve          | ApproveApproval      |

  Scenario: Requests are counted by method
    When a client sends GET "/api/v1/user"
    Then the metrics mention "path=\"GetUser\""

  Scenario: gRPC calls are counted
    When a client sends GET "/api/v1/user"
    Then the metrics mention "grpc_server_handled_total"
