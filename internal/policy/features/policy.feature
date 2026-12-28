Feature: Who has to approve

  Background:
    Given a policy needing 1 "security" and 2 "platform"
    And "sam" asks for approval

  Scenario: Enough different people approve
    When "alice" with roles "security" approves
    And "bob" with roles "platform" approves
    And "cat" with roles "platform" approves
    Then the request is approved

  Scenario: One person cannot fill two places
    When "alice" with roles "security,platform" approves
    And "bob" with roles "platform" approves
    Then the request is pending

  Scenario: A person with two roles is used where they are needed
    When "alice" with roles "security,platform" approves
    And "bob" with roles "security" approves
    And "cat" with roles "platform" approves
    Then the request is approved

  Scenario: Approving twice counts once
    When "alice" with roles "security" approves
    And "bob" with roles "platform" approves
    And "bob" with roles "platform" approves
    Then the request is pending

  Scenario: The requester never counts
    When "sam" with roles "security" approves
    And "bob" with roles "platform" approves
    And "cat" with roles "platform" approves
    Then the request is pending

  Scenario: Any eligible rejection rejects
    When "alice" with roles "security" approves
    And "bob" with roles "platform" rejects
    And "cat" with roles "platform" approves
    Then the request is rejected

  Scenario: A rejection from someone with no relevant role is ignored
    When "eve" with roles "marketing" rejects
    Then the request is pending
