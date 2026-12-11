/*
 * © 2026 CodeLibs, Inc.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */
package org.codelibs.jcifs.smb.it;

import org.codelibs.jcifs.smb.util.transport.Transport;
import java.util.List;
import java.util.ArrayList;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.spy;

import java.lang.reflect.Field;
import java.util.Collection;

import org.codelibs.jcifs.smb.Address;
import org.codelibs.jcifs.smb.CIFSContext;
import org.codelibs.jcifs.smb.NameServiceClient;
import org.codelibs.jcifs.smb.SmbTransportPool;

/**
 * The NTLM HTTP classes always log on to port 445. The test servers publish a mapped port, so this redirects the
 * transport pool of a class under test to it; everything else stays real.
 */
final class HttpContexts {

    private HttpContexts() {
    }

    static CIFSContext redirect(final Object target, final Class<?> owner, final String host, final int port) throws Exception {
        final Field field = owner.getDeclaredField("transportContext");
        field.setAccessible(true);
        final CIFSContext real = (CIFSContext) field.get(target);
        final CIFSContext context = spy(real);

        final SmbTransportPool pool = spy(real.getTransportPool());
        doAnswer(i -> {
            ((SmbTransportPool) i.getMock()).logon(i.getArgument(0), i.getArgument(1), port);
            return null;
        }).when(pool).logon(any(CIFSContext.class), any(Address.class));
        doAnswer(i -> ((SmbTransportPool) i.getMock()).getChallenge(i.getArgument(0), i.getArgument(1), port)).when(pool)
                .getChallenge(any(CIFSContext.class), any(Address.class));
        doReturn(pool).when(context).getTransportPool();

        // the explorer takes the server, port included, from the request path
        final NameServiceClient names = spy(real.getNameServiceClient());
        final Address address = real.getNameServiceClient().getByName(host);
        doReturn(address).when(names).getByName(anyString(), anyBoolean());
        doReturn(names).when(context).getNameServiceClient();

        field.set(target, context);
        return context;
    }

    /** @return the transports pooled for a redirected context */
    static List<Transport> transports(final CIFSContext context) throws Exception {
        final List<Transport> transports = new ArrayList<>();
        for (final Object transport : (Collection<?>) read(context.getTransportPool(), "connections")) {
            transports.add((Transport) transport);
        }
        return transports;
    }

    /** @return the number of sessions held by the pooled transports of a redirected context */
    static int pooledSessions(final CIFSContext context) throws Exception {
        int sessions = 0;
        for (final Object transport : (Collection<?>) read(context.getTransportPool(), "connections")) {
            sessions += ((Collection<?>) read(transport, "sessions")).size();
        }
        return sessions;
    }

    private static Object read(final Object target, final String name) throws Exception {
        for (Class<?> type = target.getClass(); type != null; type = type.getSuperclass()) {
            try {
                final Field field = type.getDeclaredField(name);
                field.setAccessible(true);
                return field.get(target);
            } catch (final NoSuchFieldException e) {
                // declared further up
            }
        }
        throw new NoSuchFieldException(name);
    }
}
