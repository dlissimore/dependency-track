/*
 * This file is part of Dependency-Track.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) OWASP Foundation. All Rights Reserved.
 */

package org.dependencytrack.resources.v1;

import alpine.common.util.UuidUtil;
import alpine.server.filters.ApiFilter;
import alpine.server.filters.AuthenticationFilter;
import alpine.server.filters.AuthorizationFilter;
import jakarta.json.JsonArray;
import jakarta.json.JsonObject;
import jakarta.ws.rs.client.Entity;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.dependencytrack.JerseyTestExtension;
import org.dependencytrack.ResourceTest;
import org.dependencytrack.auth.Permissions;
import org.dependencytrack.event.PolicyEvaluationEvent;
import org.dependencytrack.model.Component;
import org.dependencytrack.model.Policy;
import org.dependencytrack.model.PolicyCondition;
import org.dependencytrack.model.PolicyViolation;
import org.dependencytrack.model.Project;
import org.dependencytrack.model.Tag;
import org.dependencytrack.tasks.PolicyEvaluationTask;
import alpine.persistence.PaginatedResult;

import java.util.ArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.glassfish.jersey.server.ResourceConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.util.Date;
import java.util.List;

import static java.util.Collections.singletonList;
import static org.assertj.core.api.Assertions.assertThat;

class PolicyResourceTest extends ResourceTest {

    @RegisterExtension
    public static JerseyTestExtension jersey = new JerseyTestExtension(
            () -> new ResourceConfig(PolicyResource.class)
                    .register(ApiFilter.class)
                    .register(AuthenticationFilter.class)
                    .register(AuthorizationFilter.class));

    @Test
    void getPoliciesTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        for (int i = 0; i < 1000; i++) {
            qm.createPolicy("policy" + i, Policy.Operator.ANY, Policy.ViolationState.INFO);
        }

        final Response response = jersey.target(V1_POLICY)
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isEqualTo("1000");

        final JsonArray json = parseJsonArray(response);
        assertThat(json).isNotNull();
        assertThat(json).hasSize(100);
        assertThat(json.getJsonObject(0).getString("name")).isEqualTo("policy0");
    }

    @Test
    void getPolicyByUuidTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Policy policy = qm.createPolicy("policy", Policy.Operator.ANY, Policy.ViolationState.INFO);

        final Response response = jersey.target(V1_POLICY + "/" + policy.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .get();

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getHeaderString(TOTAL_COUNT_HEADER)).isNull();

        final JsonObject json = parseJsonObject(response);
        assertThat(json).isNotNull();
        assertThat(json.getString("name")).isEqualTo("policy");
    }

    @Test
    void createPolicyTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Policy policy = new Policy();
        policy.setName("policy");
        policy.setOperator(Policy.Operator.ANY);
        policy.setViolationState(Policy.ViolationState.INFO);

        final Response response = jersey.target(V1_POLICY)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(policy, MediaType.APPLICATION_JSON));

        assertThat(response.getStatus()).isEqualTo(201);

        final JsonObject json = parseJsonObject(response);
        assertThat(json).isNotNull();
        assertThat(json.getString("name")).isEqualTo("policy");
        assertThat(json.getString("operator")).isEqualTo("ANY");
        assertThat(json.getString("violationState")).isEqualTo("INFO");
        assertThat(UuidUtil.isValidUUID(json.getString("uuid")));
        assertThat(json.getBoolean("includeChildren")).isEqualTo(false);
    }

    @Test
    void createPolicySpecifyOperatorAndViolationStateTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Policy policy = new Policy();
        policy.setName("policy");
        policy.setOperator(Policy.Operator.ALL);
        policy.setViolationState(Policy.ViolationState.FAIL);

        final Response response = jersey.target(V1_POLICY)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(policy, MediaType.APPLICATION_JSON));

        assertThat(response.getStatus()).isEqualTo(201);

        final JsonObject json = parseJsonObject(response);
        assertThat(json).isNotNull();
        assertThat(json.getString("name")).isEqualTo("policy");
        assertThat(json.getString("operator")).isEqualTo("ALL");
        assertThat(json.getString("violationState")).isEqualTo("FAIL");
        assertThat(UuidUtil.isValidUUID(json.getString("uuid")));
        assertThat(json.getBoolean("includeChildren")).isEqualTo(false);
    }

    @Test
    void createPolicyUseDefaultValueTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Policy policy = new Policy();
        policy.setName("policy");

        final Response response = jersey.target(V1_POLICY)
                .request()
                .header(X_API_KEY, apiKey)
                .put(Entity.entity(policy, MediaType.APPLICATION_JSON));

        assertThat(response.getStatus()).isEqualTo(201);

        final JsonObject json = parseJsonObject(response);
        assertThat(json).isNotNull();
        assertThat(json.getString("name")).isEqualTo("policy");
        assertThat(json.getString("operator")).isEqualTo("ANY");
        assertThat(json.getString("violationState")).isEqualTo("INFO");
        assertThat(UuidUtil.isValidUUID(json.getString("uuid")));
        assertThat(json.getBoolean("includeChildren")).isEqualTo(false);
    }

    @Test
    void updatePolicyTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Policy policy = qm.createPolicy("policy", Policy.Operator.ANY, Policy.ViolationState.INFO);

        policy.setViolationState(Policy.ViolationState.FAIL);
        policy.setIncludeChildren(true);
        final Response response = jersey.target(V1_POLICY)
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.entity(policy, MediaType.APPLICATION_JSON));

        assertThat(response.getStatus()).isEqualTo(200);

        final JsonObject json = parseJsonObject(response);
        assertThat(json).isNotNull();
        assertThat(json.getString("name")).isEqualTo("policy");
        assertThat(json.getString("operator")).isEqualTo("ANY");
        assertThat(json.getString("violationState")).isEqualTo("FAIL");
        assertThat(json.getBoolean("includeChildren")).isEqualTo(true);
    }

    @Test
    void deletePolicyTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Policy policy = qm.createPolicy("policy", Policy.Operator.ANY, Policy.ViolationState.INFO);

        final Response response = jersey.target(V1_POLICY + "/" + policy.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .delete();

        assertThat(response.getStatus()).isEqualTo(204);
        assertThat(qm.getObjectByUuid(Policy.class, policy.getUuid())).isNull();
    }

    /**
     * This test verifies that associated conditions and violations get deleted as well when deleting a Policy.
     */
    @Test
    void deletePolicyCascadingTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Project project = qm.createProject("Acme Application", null, null, null, null, null, true, false);

        Component component = new Component();
        component.setProject(project);
        component.setName("ABC");
        component = qm.createComponent(component, false);

        final Policy policy = qm.createPolicy("policy", Policy.Operator.ANY, Policy.ViolationState.INFO);
        final PolicyCondition condition = qm.createPolicyCondition(policy, PolicyCondition.Subject.COORDINATES, PolicyCondition.Operator.MATCHES, "<coordinates>");

        PolicyViolation violation = new PolicyViolation();
        violation.setComponent(component);
        violation.setPolicyCondition(condition);
        violation.setType(PolicyViolation.Type.OPERATIONAL);
        violation.setTimestamp(new Date());

        qm.reconcilePolicyViolations(component, singletonList(violation));

        final Response response = jersey.target(V1_POLICY + "/" + policy.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .delete();

        assertThat(response.getStatus()).isEqualTo(204);
        assertThat(qm.getObjectByUuid(Policy.class, policy.getUuid())).isNull();
        assertThat(qm.getObjectByUuid(PolicyCondition.class, condition.getUuid())).isNull();
    }

    @Test
    void addProjectToPolicyTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Policy policy = qm.createPolicy("policy", Policy.Operator.ANY, Policy.ViolationState.INFO);
        final Project project = qm.createProject("Acme Application", null, null, null, null, null, true, false);

        final Response response = jersey.target(V1_POLICY + "/" + policy.getUuid() + "/project/" + project.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .post(null);

        assertThat(response.getStatus()).isEqualTo(200);

        final JsonObject json = parseJsonObject(response);
        assertThat(json.getJsonArray("projects")).hasSize(1);
        assertThat(json.getJsonArray("projects").get(0).asJsonObject().getString("uuid")).isEqualTo(project.getUuid().toString());
    }

    @Test
    void addProjectToPolicyProjectAlreadyAddedTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Policy policy = qm.createPolicy("policy", Policy.Operator.ANY, Policy.ViolationState.INFO);
        final Project project = qm.createProject("Acme Application", null, null, null, null, null, true, false);

        policy.setProjects(singletonList(project));
        qm.persist(policy);

        final Response response = jersey.target(V1_POLICY + "/" + policy.getUuid() + "/project/" + project.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .post(null);

        assertThat(response.getStatus()).isEqualTo(304);
    }

    @Test
    void removeProjectFromPolicyTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Policy policy = qm.createPolicy("policy", Policy.Operator.ANY, Policy.ViolationState.INFO);
        final Project project = qm.createProject("Acme Application", null, null, null, null, null, true, false);

        policy.setProjects(singletonList(project));
        qm.persist(policy);

        final Response response = jersey.target(V1_POLICY + "/" + policy.getUuid() + "/project/" + project.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .delete();

        assertThat(response.getStatus()).isEqualTo(200);
    }

    @Test
    void removeProjectFromPolicyProjectAlreadyRemovedTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Policy policy = qm.createPolicy("policy", Policy.Operator.ANY, Policy.ViolationState.INFO);
        final Project project = qm.createProject("Acme Application", null, null, null, null, null, true, false);

        final Response response = jersey.target(V1_POLICY + "/" + policy.getUuid() + "/project/" + project.getUuid())
                .request()
                .header(X_API_KEY, apiKey)
                .delete();

        assertThat(response.getStatus()).isEqualTo(304);
    }

    @Test
    void addTagToPolicyTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Policy policy = qm.createPolicy("policy", Policy.Operator.ANY, Policy.ViolationState.INFO);
        final Tag tag = qm.createTag("Policy Tag");

        final Response response = jersey.target(V1_POLICY + "/" + policy.getUuid() + "/tag/" + tag.getName())
                .request()
                .header(X_API_KEY, apiKey)
                .post(null);

        assertThat(response.getStatus()).isEqualTo(200);

        final JsonObject json = parseJsonObject(response);
        assertThat(json.getJsonArray("tags")).hasSize(1);
        assertThat(json.getJsonArray("tags").get(0).asJsonObject().getString("name")).isEqualTo(tag.getName());
    }

    @Test
    void addTagToPolicyTagAlreadyAddedTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Policy policy = qm.createPolicy("policy", Policy.Operator.ANY, Policy.ViolationState.INFO);
        final Tag tag = qm.createTag("Policy Tag");

        qm.bind(policy, List.of(tag));

        final Response response = jersey.target(V1_POLICY + "/" + policy.getUuid() + "/tag/" + tag.getName())
                .request()
                .header(X_API_KEY, apiKey)
                .post(null);

        assertThat(response.getStatus()).isEqualTo(304);
    }

    @Test
    void removeTagFromPolicyTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Policy policy = qm.createPolicy("policy", Policy.Operator.ANY, Policy.ViolationState.INFO);
        final Tag tag = qm.createTag("Policy Tag");

        qm.bind(policy, List.of(tag));

        final Response response = jersey.target(V1_POLICY + "/" + policy.getUuid() + "/tag/" + tag.getName())
                .request()
                .header(X_API_KEY, apiKey)
                .delete();

        assertThat(response.getStatus()).isEqualTo(200);
    }

    @Test
    void removeTagFromPolicyTagDoesNotExistTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Policy policy = qm.createPolicy("policy", Policy.Operator.ANY, Policy.ViolationState.INFO);
        final Tag tag = qm.createTag("Policy Tag");

        final Response response = jersey.target(V1_POLICY + "/" + policy.getUuid() + "/tag/" + tag.getName())
                .request()
                .header(X_API_KEY, apiKey)
                .delete();

        assertThat(response.getStatus()).isEqualTo(304);
    }

    // Manual Policy Evaluation Tests

    @Test
    void evaluateComponentTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Project project = qm.createProject("Test Project", null, "1.0", null, null, null, true, false);

        Component component = new Component();
        component.setProject(project);
        component.setName("Test Component");
        component.setVersion("1.0.0");
        component = qm.createComponent(component, false);

        final Response response = jersey.target(V1_POLICY + "/component/" + component.getUuid() + "/evaluate")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(""));

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.hasEntity()).isFalse();
    }

    @Test
    void evaluateComponentNotFoundTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Response response = jersey.target(V1_POLICY + "/component/" + java.util.UUID.randomUUID() + "/evaluate")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(""));

        assertThat(response.getStatus()).isEqualTo(404);
        assertThat(getPlainTextBody(response)).contains("component could not be found");
    }

    @Test
    void evaluateComponentInvalidUuidTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Response response = jersey.target(V1_POLICY + "/component/invalid-uuid/evaluate")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(""));

        assertThat(response.getStatus()).isEqualTo(400);
    }

    @Test
    void evaluateProjectTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Project project = qm.createProject("Test Project", null, "1.0", null, null, null, true, false);

        // Create some components for the project
        for (int i = 0; i < 3; i++) {
            Component component = new Component();
            component.setProject(project);
            component.setName("Component " + i);
            component.setVersion("1.0.0");
            qm.createComponent(component, false);
        }

        final Response response = jersey.target(V1_POLICY + "/project/" + project.getUuid() + "/evaluate")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(""));

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.hasEntity()).isFalse();
    }

    @Test
    void evaluateProjectNotFoundTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Response response = jersey.target(V1_POLICY + "/project/" + java.util.UUID.randomUUID() + "/evaluate")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(""));

        assertThat(response.getStatus()).isEqualTo(404);
        assertThat(getPlainTextBody(response)).contains("project could not be found");
    }

    @Test
    void evaluateProjectInvalidUuidTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Response response = jersey.target(V1_POLICY + "/project/invalid-uuid/evaluate")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(""));

        assertThat(response.getStatus()).isEqualTo(400);
    }

    @Test
    void evaluateProjectEmptyTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        // Test project with no components
        final Project project = qm.createProject("Empty Project", null, "1.0", null, null, null, true, false);

        final Response response = jersey.target(V1_POLICY + "/project/" + project.getUuid() + "/evaluate")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(""));

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.hasEntity()).isFalse();
    }

    @Test
    void evaluatePortfolioTest() {
        initializeWithPermissions(Permissions.PORTFOLIO_MANAGEMENT);

        // Create multiple projects with components
        for (int i = 0; i < 3; i++) {
            final Project project = qm.createProject("Project " + i, null, "1.0", null, null, null, true, false);

            Component component = new Component();
            component.setProject(project);
            component.setName("Component " + i);
            component.setVersion("1.0.0");
            qm.createComponent(component, false);
        }

        final Response response = jersey.target(V1_POLICY + "/portfolio/evaluate")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(""));

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.hasEntity()).isFalse();
    }

    @Test
    void evaluatePortfolioEmptyTest() {
        initializeWithPermissions(Permissions.PORTFOLIO_MANAGEMENT);

        // Test with no projects (or only the default test data)
        final Response response = jersey.target(V1_POLICY + "/portfolio/evaluate")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(""));

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.hasEntity()).isFalse();
    }

    // Permission Tests

    @Test
    void evaluateComponentWithoutPermissionTest() {
        // Create test data
        final Project project = qm.createProject("Test Project", null, "1.0", null, null, null, true, false);
        Component component = new Component();
        component.setProject(project);
        component.setName("Test Component");
        component = qm.createComponent(component, false);

        // Try to evaluate without POLICY_MANAGEMENT permission
        final Response response = jersey.target(V1_POLICY + "/component/" + component.getUuid() + "/evaluate")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(""));

        assertThat(response.getStatus()).isEqualTo(403);
    }

    @Test
    void evaluateComponentWithPermissionTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Project project = qm.createProject("Test Project", null, "1.0", null, null, null, true, false);
        Component component = new Component();
        component.setProject(project);
        component.setName("Test Component");
        component = qm.createComponent(component, false);

        final Response response = jersey.target(V1_POLICY + "/component/" + component.getUuid() + "/evaluate")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(""));

        assertThat(response.getStatus()).isEqualTo(200);
    }

    @Test
    void evaluateProjectWithoutPermissionTest() {
        final Project project = qm.createProject("Test Project", null, "1.0", null, null, null, true, false);

        // Try to evaluate without POLICY_MANAGEMENT permission
        final Response response = jersey.target(V1_POLICY + "/project/" + project.getUuid() + "/evaluate")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(""));

        assertThat(response.getStatus()).isEqualTo(403);
    }

    @Test
    void evaluateProjectWithPermissionTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Project project = qm.createProject("Test Project", null, "1.0", null, null, null, true, false);

        final Response response = jersey.target(V1_POLICY + "/project/" + project.getUuid() + "/evaluate")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(""));

        assertThat(response.getStatus()).isEqualTo(200);
    }

    @Test
    void evaluatePortfolioWithoutPermissionTest() {
        // Try to evaluate without PORTFOLIO_MANAGEMENT permission
        final Response response = jersey.target(V1_POLICY + "/portfolio/evaluate")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(""));

        assertThat(response.getStatus()).isEqualTo(403);
    }

    @Test
    void evaluatePortfolioWithPermissionTest() {
        initializeWithPermissions(Permissions.PORTFOLIO_MANAGEMENT);

        final Response response = jersey.target(V1_POLICY + "/portfolio/evaluate")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(""));

        assertThat(response.getStatus()).isEqualTo(200);
    }

    @Test
    void evaluatePortfolioWithWrongPermissionTest() {
        // Try with POLICY_MANAGEMENT instead of PORTFOLIO_MANAGEMENT
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        final Response response = jersey.target(V1_POLICY + "/portfolio/evaluate")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(""));

        assertThat(response.getStatus()).isEqualTo(403);
    }

    // Integration Tests

    /**
     * End-to-end workflow test: Create policy → Create components → Trigger evaluation → Verify violations
     */
    @Test
    void evaluateProjectEndToEndWorkflowTest() {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        // Step 1: Create a project with components
        final Project project = qm.createProject("Integration Test Project", null, "1.0", null, null, null, true, false);

        final List<Component> components = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            Component component = new Component();
            component.setProject(project);
            component.setName("test-component-" + i);
            component.setVersion("1.0." + i);
            component.setGroup("org.example");
            component = qm.createComponent(component, false);
            components.add(component);
        }

        // Step 2: Create a policy with a condition that will match our components
        final Policy policy = qm.createPolicy("Integration Test Policy", Policy.Operator.ANY, Policy.ViolationState.FAIL);
        final PolicyCondition condition = qm.createPolicyCondition(
                policy,
                PolicyCondition.Subject.COORDINATES,
                PolicyCondition.Operator.MATCHES,
                "{ 'group': 'org.example', 'name': '*', 'version': '*' }"
        );

        // Step 3: Trigger manual policy evaluation via API endpoint
        final Response response = jersey.target(V1_POLICY + "/project/" + project.getUuid() + "/evaluate")
                .request()
                .header(X_API_KEY, apiKey)
                .post(Entity.json(""));

        // Step 4: Verify the API call succeeded
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.hasEntity()).isFalse();

        // Step 5: Process the event (simulating the PolicyEvaluationTask)
        final PolicyEvaluationEvent event = new PolicyEvaluationEvent(components).project(project);
        final PolicyEvaluationTask task = new PolicyEvaluationTask();
        task.inform(event);

        // Step 6: Verify policy violations were created
        final PaginatedResult violationsResult = qm.getPolicyViolations(project, false);
        assertThat(violationsResult.getTotal()).isGreaterThan(0);

        // Step 7: Verify violations are for our components
        final List<PolicyViolation> violations = violationsResult.getList(PolicyViolation.class);
        assertThat(violations).isNotEmpty();
        assertThat(violations.get(0).getPolicyCondition().getPolicy().getName()).isEqualTo("Integration Test Policy");
    }

    /**
     * Concurrency test: Trigger evaluations on multiple projects simultaneously
     */
    @Test
    void evaluateMultipleProjectsConcurrentlyTest() throws InterruptedException {
        initializeWithPermissions(Permissions.POLICY_MANAGEMENT);

        // Create multiple projects with components
        final int projectCount = 5;
        final List<Project> projects = new ArrayList<>();

        for (int i = 0; i < projectCount; i++) {
            final Project project = qm.createProject("Concurrent Project " + i, null, "1.0", null, null, null, true, false);

            // Add components to each project
            for (int j = 0; j < 3; j++) {
                Component component = new Component();
                component.setProject(project);
                component.setName("Component " + j);
                component.setVersion("1.0." + j);
                qm.createComponent(component, false);
            }

            projects.add(project);
        }

        // Use CountDownLatch to coordinate concurrent API calls
        final CountDownLatch startLatch = new CountDownLatch(1);
        final CountDownLatch completionLatch = new CountDownLatch(projectCount);
        final AtomicInteger successCount = new AtomicInteger(0);
        final AtomicInteger failureCount = new AtomicInteger(0);

        // Launch concurrent threads to trigger evaluation for each project
        final List<Thread> threads = new ArrayList<>();
        for (final Project project : projects) {
            final Thread thread = new Thread(() -> {
                try {
                    // Wait for all threads to be ready
                    startLatch.await();

                    // Trigger evaluation
                    final Response response = jersey.target(V1_POLICY + "/project/" + project.getUuid() + "/evaluate")
                            .request()
                            .header(X_API_KEY, apiKey)
                            .post(Entity.json(""));

                    // Track success/failure
                    if (response.getStatus() == 200) {
                        successCount.incrementAndGet();
                    } else {
                        failureCount.incrementAndGet();
                    }

                    response.close();
                } catch (Exception e) {
                    failureCount.incrementAndGet();
                } finally {
                    completionLatch.countDown();
                }
            });
            threads.add(thread);
            thread.start();
        }

        // Release all threads simultaneously
        startLatch.countDown();

        // Wait for all threads to complete (with timeout)
        final boolean completed = completionLatch.await(30, TimeUnit.SECONDS);

        // Verify all threads completed
        assertThat(completed).isTrue();

        // Verify all evaluations succeeded
        assertThat(successCount.get()).isEqualTo(projectCount);
        assertThat(failureCount.get()).isEqualTo(0);

        // Verify no exceptions were thrown
        for (Thread thread : threads) {
            thread.join(1000); // Wait for thread cleanup
        }
    }
}
