package tn.supcom.examguard.iam;

import org.junit.jupiter.api.Test;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;

class DeploymentDescriptorTest {
    @Test
    void parsesTheWebDescriptorAndRequiresConfidentialTransport() throws Exception {
        var factory = DocumentBuilderFactory.newDefaultInstance();
        factory.setNamespaceAware(true);
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        var descriptor = Path.of("src", "main", "webapp", "WEB-INF", "web.xml");
        var document = factory.newDocumentBuilder().parse(descriptor.toFile());

        var transport = document.getElementsByTagNameNS("https://jakarta.ee/xml/ns/jakartaee", "transport-guarantee");
        assertEquals(1, transport.getLength());
        assertEquals("CONFIDENTIAL", transport.item(0).getTextContent());
    }
}
