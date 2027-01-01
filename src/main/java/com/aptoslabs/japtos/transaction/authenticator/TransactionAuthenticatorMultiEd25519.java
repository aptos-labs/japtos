package com.aptoslabs.japtos.transaction.authenticator;

import com.aptoslabs.japtos.bcs.Serializable;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.crypto.Ed25519PublicKey;
import com.aptoslabs.japtos.core.crypto.MultiEd25519Signature;
import com.aptoslabs.japtos.core.crypto.Signature;

import java.io.IOException;
import java.util.List;

/**
 * MultiEd25519 transaction authenticator.
 *
 * <p>The signature is normally a {@link MultiEd25519Signature}, which names its signers. A plain Ed25519
 * {@link Signature} is taken to be made by the first key.</p>
 */
public class TransactionAuthenticatorMultiEd25519 implements Serializable {
    private final List<Ed25519PublicKey> publicKeys;
    private final Signature signature;
    private final int threshold;

    public TransactionAuthenticatorMultiEd25519(List<Ed25519PublicKey> publicKeys, Signature signature, int threshold) {
        this.publicKeys = publicKeys;
        this.signature = signature;
        this.threshold = threshold;
    }

    @Override
    public void serialize(Serializer serializer) throws IOException {
        // TransactionAuthenticator variant: 1 = MultiEd25519
        serializer.serializeU32AsUleb128(1);

        MultiEd25519Authenticator account = new MultiEd25519Authenticator(publicKeys, signature, threshold);
        account.getMultiEd25519PublicKey().serialize(serializer);
        account.getMultiEd25519Signature().serialize(serializer);
    }

    public List<Ed25519PublicKey> getPublicKeys() {
        return publicKeys;
    }

    public Signature getSignature() {
        return signature;
    }

    public int getThreshold() {
        return threshold;
    }

    @Override
    public String toString() {
        return "TransactionAuthenticatorMultiEd25519{" +
                "publicKeys=" + publicKeys.toString() +
                ", signature=" + signature.toString() +
                ", threshold=" + threshold +
                '}';
    }
}
