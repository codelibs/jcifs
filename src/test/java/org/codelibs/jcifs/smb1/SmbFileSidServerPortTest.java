package org.codelibs.jcifs.smb1;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.spy;

import java.util.ArrayList;
import java.util.List;

import org.codelibs.jcifs.smb1.dcerpc.DcerpcHandle;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.MockedStatic;

/**
 * The server that the SIDs of a file are resolved on: resolving opens a connection of its own, so it needs the port of
 * the URL, or it goes to whatever listens on the default port of that host.
 */
class SmbFileSidServerPortTest {

    @ParameterizedTest
    @CsvSource({ "smb1://127.0.0.1:1445/share/a.txt, 127.0.0.1:1445", "smb1://127.0.0.1/share/a.txt, 127.0.0.1" })
    void getSecurityResolvesSidsOnTheServerOfTheUrl(final String url, final String server) throws Exception {
        final SmbFile file = fileWithSecurityDescriptor(url);
        final List<String> servers = new ArrayList<>();

        try (MockedStatic<SID> sid = mockStatic(SID.class, invocation -> {
            servers.add(invocation.getArgument(0));
            return null;
        })) {
            file.getSecurity(true);
        }

        assertEquals(List.of(server), servers);
    }

    @ParameterizedTest
    @CsvSource({ "smb1://127.0.0.1:1445/share/a.txt, 127.0.0.1:1445", "smb1://127.0.0.1/share/a.txt, 127.0.0.1" })
    void unresolvedSidsKeepTheServerOfTheUrl(final String url, final String server) throws Exception {
        final ACE[] aces = fileWithSecurityDescriptor(url).getSecurity(false);

        assertEquals(server, aces[0].sid.origin_server);
    }

    @ParameterizedTest
    @CsvSource({ "smb1://127.0.0.1:1445/share/a.txt, 127.0.0.1:1445", "smb1://127.0.0.1/share/a.txt, 127.0.0.1" })
    void ownersAreResolvedOnTheServerOfTheUrl(final String url, final String server) throws Exception {
        final SmbFile file = fileWithSecurityDescriptor(url);
        final List<String> servers = new ArrayList<>();

        try (MockedStatic<SID> sid = mockStatic(SID.class, invocation -> {
            servers.add(invocation.getArgument(0));
            return null;
        })) {
            file.getOwnerUser();
            file.getOwnerGroup();
        }

        assertEquals(List.of(server, server), servers);
    }

    @Test
    void shareSecurityIsReadFromTheServerOfTheUrl() throws Exception {
        final SmbFile file = fileWithSecurityDescriptor("smb1://127.0.0.1:1445/share/");
        doNothing().when(file).resolveDfs(null);
        file.tree = mock(SmbTree.class);
        final List<String> bindings = new ArrayList<>();

        try (MockedStatic<DcerpcHandle> handle = mockStatic(DcerpcHandle.class, invocation -> {
            bindings.add(invocation.getArgument(0));
            return mock(DcerpcHandle.class);
        })) {
            file.getShareSecurity(false);
        }

        assertEquals(List.of("ncacn_np:127.0.0.1:1445[\\PIPE\\srvsvc]"), bindings);
    }

    /** A file whose security descriptor is answered without a server: one ACE, an owner and a group. */
    private SmbFile fileWithSecurityDescriptor(final String url) throws Exception {
        final SID sid = new SID("S-1-5-21-1-2-3-1001");
        final SmbFile file = spy(new SmbFile(url, NtlmPasswordAuthentication.ANONYMOUS));
        doReturn(false).when(file).isDirectory();
        doReturn(1).when(file).open0(anyInt(), anyInt(), anyInt(), anyInt());
        doNothing().when(file).close(anyInt(), anyLong());
        doAnswer(invocation -> {
            final NtTransQuerySecurityDescResponse response = invocation.getArgument(1);
            final SecurityDescriptor descriptor = new SecurityDescriptor();
            final ACE ace = new ACE();
            ace.sid = sid;
            descriptor.aces = new ACE[] { ace };
            descriptor.owner_user = sid;
            descriptor.owner_group = sid;
            response.securityDescriptor = descriptor;
            return null;
        }).when(file).send(any(), any());
        return file;
    }
}
