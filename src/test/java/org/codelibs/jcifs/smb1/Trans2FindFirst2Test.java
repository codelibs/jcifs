package org.codelibs.jcifs.smb1;

import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class Trans2FindFirst2Test {

    @Test
    @DisplayName("the default list size leaves room for the reply parameters in the receive buffer")
    void defaultListSizeFitsInTheReceiveBuffer() {
        assertTrue(Trans2FindFirst2.LIST_SIZE <= SmbComTransaction.TRANSACTION_BUF_SIZE - 512, "list size " + Trans2FindFirst2.LIST_SIZE);
    }
}
