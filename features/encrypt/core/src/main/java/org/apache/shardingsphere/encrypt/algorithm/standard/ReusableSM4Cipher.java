/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.apache.shardingsphere.encrypt.algorithm.standard;

import lombok.SneakyThrows;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.Security;

final class ReusableSM4Cipher {
    
    private final String transformation;
    
    private final SecretKeySpec secretKey;
    
    private final IvParameterSpec ivParameterSpec;
    
    private final boolean useIv;
    
    private final ThreadLocal<Cipher> encryptCipher = new ThreadLocal<>();
    
    private final ThreadLocal<Cipher> decryptCipher = new ThreadLocal<>();
    
    static {
        Security.addProvider(new BouncyCastleProvider());
    }
    
    ReusableSM4Cipher(final String transformation, final byte[] key, final byte[] iv) {
        this.transformation = transformation;
        secretKey = new SecretKeySpec(key, "SM4");
        ivParameterSpec = new IvParameterSpec(iv);
        useIv = 0 != iv.length;
    }
    
    byte[] encrypt(final byte[] value) {
        return handle(encryptCipher, Cipher.ENCRYPT_MODE, value);
    }
    
    byte[] decrypt(final byte[] value) throws GeneralSecurityException {
        return handle(decryptCipher, Cipher.DECRYPT_MODE, value);
    }
    
    @SneakyThrows(GeneralSecurityException.class)
    private byte[] handle(final ThreadLocal<Cipher> ciphers, final int mode, final byte[] value) {
        Cipher result = ciphers.get();
        if (null == result) {
            result = createCipher(mode);
            ciphers.set(result);
        }
        boolean completed = false;
        try {
            byte[] handledValue = result.doFinal(value);
            completed = true;
            return handledValue;
        } finally {
            if (!completed) {
                ciphers.remove();
            }
        }
    }
    
    @SneakyThrows(GeneralSecurityException.class)
    private Cipher createCipher(final int mode) {
        Cipher result = Cipher.getInstance(transformation, BouncyCastleProvider.PROVIDER_NAME);
        if (useIv) {
            result.init(mode, secretKey, ivParameterSpec);
        } else {
            result.init(mode, secretKey);
        }
        return result;
    }
}
