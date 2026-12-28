Feature: Signed approvals
  Production restores need one person from security and two from platform.

  Scenario: An approval is given, used and revoked
    When "mch_bot" asks to "restore" "db/prod/orders" for "mch_deployer"
    Then the approval is "STATUS_PENDING"
    When "user_alice" with roles "security" approves
    And "user_bob" with roles "platform" approves
    Then the approval is "STATUS_PENDING"
    When "user_cat" with roles "platform" approves
    Then the approval is "STATUS_APPROVED"
    And the attestation checks out offline
    And "mch_deployer" finds "restore" on "db/prod/orders" by "mch_bot" valid
    And "mch_deployer" finds "restore" on "db/prod/orders" by "mch_bot" valid
    And "mch_deployer" finds "drop" on "db/prod/orders" by "mch_bot" invalid
    And "mch_deployer" finds "restore" on "db/prod/users" by "mch_bot" invalid
    And "mch_deployer" finds "restore" on "db/prod/orders" by "mch_other" invalid
    And "mch_bot" finds "restore" on "db/prod/orders" by "mch_bot" invalid
    When "user_alice" with roles "security" revokes it
    Then the call is answered 200
    And the approval is "STATUS_REVOKED"
    And "mch_deployer" finds "restore" on "db/prod/orders" by "mch_bot" invalid

  Scenario: One rejection rejects
    When "mch_bot" asks to "restore" "db/prod/orders" for "mch_deployer"
    And "user_alice" with roles "security" rejects
    Then the approval is "STATUS_REJECTED"
    When "user_bob" with roles "platform" approves
    Then the call is answered 400

  Scenario: Who cannot approve or look
    When "user_sam" asks to "restore" "db/prod/orders" for "mch_deployer"
    And "user_sam" with roles "security" approves
    Then the call is answered 403
    When "mch_bot" with roles "security" approves
    Then the call is answered 404
    When "user_eve" reads it
    Then the call is answered 404
    When someone without a token lists approvals
    Then the call is answered 401

  Scenario: Requests the service refuses
    When someone sends a 2 MB request without a token
    Then the call is answered 400
    When "mch_bot" asks to "drop" "db/prod/orders" for "mch_deployer"
    Then the call is answered 400
    When "mch_bot" asks to "restore" "db/prod/orders" for "mch_deployer" lasting "7200s"
    Then the call is answered 400
