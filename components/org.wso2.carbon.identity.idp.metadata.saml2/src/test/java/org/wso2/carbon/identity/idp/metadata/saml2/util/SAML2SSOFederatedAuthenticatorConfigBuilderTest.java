/*
 * Copyright (c) 2026, WSO2 LLC. (http://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package org.wso2.carbon.identity.idp.metadata.saml2.util;

import org.apache.axiom.om.util.AXIOMUtil;
import org.testng.annotations.Test;
import org.wso2.carbon.identity.application.common.IdentityApplicationManagementException;
import org.wso2.carbon.identity.application.common.model.FederatedAuthenticatorConfig;
import org.wso2.carbon.identity.application.common.model.Property;
import org.wso2.carbon.identity.application.common.util.IdentityApplicationConstants;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertTrue;
import static org.testng.Assert.expectThrows;

/**
 * Unit tests for {@link SAML2SSOFederatedAuthenticatorConfigBuilder}.
 */
public class SAML2SSOFederatedAuthenticatorConfigBuilderTest {

    private static final String IDP_ENTITY_ID = "https://idp.example.com";

    private static final String IDP_METADATA =
            "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"" + IDP_ENTITY_ID +
                    "\">" +
            "<md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">" +
            "<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" " +
                    "Location=\"https://idp.example.com/sso\"/>" +
            "</md:IDPSSODescriptor>" +
            "</md:EntityDescriptor>";

    private static final String SAML_RESPONSE =
            "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" " +
                    "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_response\" Version=\"2.0\" " +
                    "IssueInstant=\"2026-12-15T18:35:38Z\">" +
            "<saml:Issuer>" + IDP_ENTITY_ID + "</saml:Issuer>" +
            "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>" +
            "</samlp:Response>";

    @Test
    public void testBuildWithIdPMetadata() throws Exception {

        FederatedAuthenticatorConfig config = SAML2SSOFederatedAuthenticatorConfigBuilder.build(
                AXIOMUtil.stringToOM(IDP_METADATA), new StringBuilder());

        assertNotNull(config);
        String entityId = null;
        for (Property property : config.getProperties()) {
            if (property != null && IdentityApplicationConstants.Authenticator.SAML2SSO.IDP_ENTITY_ID
                    .equals(property.getName())) {
                entityId = property.getValue();
            }
        }
        assertEquals(entityId, IDP_ENTITY_ID);
    }

    @Test
    public void testBuildWithNonMetadataRootElement() throws Exception {

        IdentityApplicationManagementException e = expectThrows(IdentityApplicationManagementException.class,
                () -> SAML2SSOFederatedAuthenticatorConfigBuilder.build(AXIOMUtil.stringToOM(SAML_RESPONSE),
                        new StringBuilder()));

        assertTrue(e.getMessage().contains("The root element must be EntityDescriptor"), e.getMessage());
        assertTrue(e.getMessage().contains("Response"), e.getMessage());
    }
}
