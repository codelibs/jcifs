/*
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
package org.codelibs.jcifs.smb.internal.smb2;

/**
 * A request whose payload the transport may shorten to what the credit window can pay for.
 *
 * <p>
 * Only a request whose caller advances by the count the server returns, and then carries on with the rest, may allow
 * it.
 * </p>
 */
public interface CreditAdjustableRequest {

    /**
     * @return the charge stamped on the request, zero when multi-credit was not negotiated
     */
    int getCreditCharge();

    /**
     * @return whether the payload may be shortened without changing what the request means
     */
    boolean isCreditAdjustmentAllowed();

    /**
     * Shortens the payload to what the given credits pay for. Has to happen before message ids are assigned.
     *
     * @param credits the number of credits reserved for this request
     */
    void limitToCredits(int credits);
}
