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

import lombok.Getter;
import org.apache.commons.codec.binary.Base64;
import org.apache.shardingsphere.encrypt.like.L;
import org.apache.shardingsphere.encrypt.spi.EncryptAlgorithm;
import org.apache.shardingsphere.encrypt.spi.EncryptAlgorithmMetaData;
import org.apache.shardingsphere.infra.algorithm.core.config.AlgorithmConfiguration;
import org.apache.shardingsphere.infra.algorithm.core.context.AlgorithmSQLContext;
import org.apache.shardingsphere.infra.algorithm.core.exception.AlgorithmInitializationException;
import org.apache.shardingsphere.infra.exception.ShardingSpherePreconditions;
import org.apache.shardingsphere.infra.util.props.PropertiesBuilder;
import org.apache.shardingsphere.infra.util.props.PropertiesBuilder.Property;

import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.Properties;

public final class RC4LIKEEncryptAlgorithm implements EncryptAlgorithm {
    
    private static final String RC4_KEY = "rc4-key-value";
    
    private static final String ID_KEY = "key-id";
    
    private static final String CIPHER_SUFFIX = "|^|";
    
    private static final int KEY_MIN_LENGTH = 5;
    
    private static final int SBOX_LENGTH = 256;
    
    @Getter
    private final EncryptAlgorithmMetaData metaData = new EncryptAlgorithmMetaData(true, true, true);
    
    private Properties props;
    
    private byte[] rc4Key;
    
    private String key;
    
    private L.LikeMask likeMask;
    
    private String id;
    
    @Override
    public void init(final Properties props) {
        this.props = props;
        rc4Key = getKey(props);
        key = props.getProperty(RC4_KEY);
        likeMask = L.createMask(key);
        id = String.valueOf(props.getProperty(ID_KEY));
    }
    
    private byte[] getKey(final Properties props) {
        byte[] result = props.getProperty(RC4_KEY, "").getBytes(StandardCharsets.UTF_8);
        ShardingSpherePreconditions.checkState(KEY_MIN_LENGTH <= result.length && SBOX_LENGTH > result.length,
                () -> new AlgorithmInitializationException(this, "Key length has to be between %s and %s", KEY_MIN_LENGTH, SBOX_LENGTH - 1));
        return result;
    }
    
    private byte[] crypt(final byte[] message) {
        int[] sBox = getSBox();
        byte[] result = new byte[message.length];
        int i = 0;
        int j = 0;
        for (int n = 0; n < message.length; n++) {
            i = (i + 1) % SBOX_LENGTH;
            j = (j + sBox[i]) % SBOX_LENGTH;
            swap(i, j, sBox);
            int rand = sBox[(sBox[i] + sBox[j]) % SBOX_LENGTH];
            result[n] = (byte) (rand ^ message[n]);
        }
        return result;
    }
    
    private int[] getSBox() {
        int[] result = new int[SBOX_LENGTH];
        int j = 0;
        for (int i = 0; i < SBOX_LENGTH; i++) {
            result[i] = i;
        }
        for (int i = 0; i < SBOX_LENGTH; i++) {
            j = (j + result[i] + (rc4Key[i % rc4Key.length]) & 0xFF) % SBOX_LENGTH;
            swap(i, j, result);
        }
        return result;
    }
    
    private void swap(final int i, final int j, final int[] sBox) {
        int temp = sBox[i];
        sBox[i] = sBox[j];
        sBox[j] = temp;
    }
    
    @Override
    public Object encrypt(final Object plainValue, final AlgorithmSQLContext algorithmSQLContext) {
        if (null == plainValue) {
            return null;
        }
        String plainText = EncryptValueUtils.asString(plainValue);
        if (Objects.equals(plainText, "")) {
            return "";
        }
        String encryptedValue = Base64.encodeBase64String(crypt(plainText.getBytes(StandardCharsets.UTF_8)));
        return L.likeEncrypt(plainText, likeMask) + CIPHER_SUFFIX + encryptedValue + CIPHER_SUFFIX;
    }
    
    @Override
    public Object decrypt(final Object cipherValue, final AlgorithmSQLContext algorithmSQLContext) {
        if (null == cipherValue) {
            return null;
        }
        String cipherText = EncryptValueUtils.asString(cipherValue).trim();
        if (cipherText.isEmpty()) {
            return "";
        }
        String encryptedValue = getEncryptedValue(cipherText);
        try {
            return new String(crypt(java.util.Base64.getDecoder().decode(encryptedValue)), StandardCharsets.UTF_8);
        } catch (final IllegalArgumentException ignored) {
            return encryptedValue;
        }
    }
    
    private String getEncryptedValue(final String value) {
        String[] parts = value.split("\\|\\^\\|");
        return parts.length > 1 ? parts[1] : value;
    }
    
    @Override
    public AlgorithmConfiguration toConfiguration() {
        return new AlgorithmConfiguration(getType(), PropertiesBuilder.build(new Property(RC4_KEY, props.getProperty(RC4_KEY)), new Property(ID_KEY, props.getProperty(ID_KEY, ""))));
    }
    
    @Override
    public String getType() {
        return "RC4_LIKE";
    }
    
    @Override
    public String getID() {
        return id;
    }
}
