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

import com.google.common.base.Strings;
import lombok.Getter;
import org.apache.commons.codec.digest.DigestUtils;
import org.apache.commons.codec.digest.MessageDigestAlgorithms;
import org.apache.commons.lang3.StringUtils;
import org.apache.shardingsphere.encrypt.like.L;
import org.apache.shardingsphere.encrypt.spi.EncryptAlgorithm;
import org.apache.shardingsphere.encrypt.spi.EncryptAlgorithmMetaData;
import org.apache.shardingsphere.infra.algorithm.core.config.AlgorithmConfiguration;
import org.apache.shardingsphere.infra.algorithm.core.context.AlgorithmSQLContext;
import org.apache.shardingsphere.infra.algorithm.core.exception.AlgorithmInitializationException;
import org.apache.shardingsphere.infra.exception.ShardingSpherePreconditions;
import org.apache.shardingsphere.infra.util.props.PropertiesBuilder;
import org.apache.shardingsphere.infra.util.props.PropertiesBuilder.Property;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.Properties;

public final class AESLIKEEncryptAlgorithm implements EncryptAlgorithm {
    
    private static final String AES_KEY = "aes-key-value";
    
    private static final String ID_KEY = "key-id";
    
    private static final String DIGEST_ALGORITHM_NAME = "digest-algorithm-name";
    
    private static final String CIPHER_SUFFIX = "|^|";
    
    @Getter
    private final EncryptAlgorithmMetaData metaData = new EncryptAlgorithmMetaData(true, true, true);
    
    private Properties props;
    
    private SecretKeySpec secretKey;
    
    private L.LikeMask likeMask;
    
    private ThreadLocal<Cipher> encryptCipher;
    
    private ThreadLocal<Cipher> decryptCipher;
    
    private String id;
    
    @Override
    public void init(final Properties props) {
        this.props = props;
        String key = props.getProperty(AES_KEY);
        secretKey = new SecretKeySpec(getSecretKey(props, key), "AES");
        likeMask = L.createMask(key);
        encryptCipher = new ThreadLocal<>();
        decryptCipher = new ThreadLocal<>();
        id = String.valueOf(props.getProperty(ID_KEY));
    }
    
    private byte[] getSecretKey(final Properties props, final String aesKey) {
        ShardingSpherePreconditions.checkState(!Strings.isNullOrEmpty(aesKey), () -> new AlgorithmInitializationException(this, "%s can not be null or empty", AES_KEY));
        String digestAlgorithm = props.getProperty(DIGEST_ALGORITHM_NAME, MessageDigestAlgorithms.SHA_1);
        return Arrays.copyOf(DigestUtils.getDigest(digestAlgorithm.toUpperCase()).digest(aesKey.getBytes(StandardCharsets.UTF_8)), 16);
    }
    
    @Override
    public String encrypt(final Object plainValue, final AlgorithmSQLContext algorithmSQLContext) {
        if (null == plainValue) {
            return null;
        }
        String plainText = EncryptValueUtils.asString(plainValue);
        if (Objects.equals(plainText, "")) {
            return "";
        }
        boolean completed = false;
        try {
            byte[] result = getCipher(encryptCipher, Cipher.ENCRYPT_MODE).doFinal(plainText.getBytes(StandardCharsets.UTF_8));
            String encryptedValue = L.likeEncrypt(plainText, likeMask) + CIPHER_SUFFIX + Base64.getEncoder().encodeToString(result) + CIPHER_SUFFIX;
            completed = true;
            return encryptedValue;
        } catch (final GeneralSecurityException ignored) {
            return "";
        } finally {
            if (!completed) {
                encryptCipher.remove();
            }
        }
    }
    
    @Override
    public Object decrypt(final Object cipherValue, final AlgorithmSQLContext algorithmSQLContext) {
        if (null == cipherValue) {
            return null;
        }
        String encryptedValue = getEncryptedValue(EncryptValueUtils.asString(cipherValue).trim());
        try {
            byte[] result = getCipher(decryptCipher, Cipher.DECRYPT_MODE).doFinal(Base64.getDecoder().decode(encryptedValue));
            return new String(result, StandardCharsets.UTF_8);
        } catch (final IllegalArgumentException | GeneralSecurityException ignored) {
            decryptCipher.remove();
            return encryptedValue;
        }
    }
    
    private String getEncryptedValue(final String value) {
        if (value.length() < CIPHER_SUFFIX.length()) {
            return value;
        }
        String[] parts = value.split("\\|\\^\\|");
        return parts.length > 1 ? parts[1] : parts[0];
    }
    
    private Cipher getCipher(final ThreadLocal<Cipher> ciphers, final int mode) throws GeneralSecurityException {
        Cipher result = ciphers.get();
        if (null == result) {
            result = Cipher.getInstance("AES");
            result.init(mode, secretKey);
            ciphers.set(result);
        }
        return result;
    }
    
    @Override
    public AlgorithmConfiguration toConfiguration() {
        return new AlgorithmConfiguration(getType(), PropertiesBuilder.build(new Property(AES_KEY, props.getProperty(AES_KEY)),
                new Property(DIGEST_ALGORITHM_NAME, StringUtils.upperCase(props.getProperty(DIGEST_ALGORITHM_NAME, MessageDigestAlgorithms.SHA_1))),
                new Property(ID_KEY, props.getProperty(ID_KEY, ""))));
    }
    
    @Override
    public String getType() {
        return "AES_LIKE";
    }
    
    @Override
    public String getID() {
        return id;
    }
}
