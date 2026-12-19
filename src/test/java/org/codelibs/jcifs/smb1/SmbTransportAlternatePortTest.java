package org.codelibs.jcifs.smb1;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * The port that is tried when a server cannot be connected to. Only the two SMB ports stand in for each other: with any
 * other port, falling back would send the credentials to a server that the URL does not name.
 */
class SmbTransportAlternatePortTest {

    @ParameterizedTest
    @CsvSource({ "0, 139", "445, 139", "139, 445", "1445, -1", "1, -1" })
    void onlyTheSmbPortsHaveAnAlternative(final int port, final int alternatePort) {
        assertEquals(alternatePort, SmbTransport.getAlternatePort(port));
    }
}
