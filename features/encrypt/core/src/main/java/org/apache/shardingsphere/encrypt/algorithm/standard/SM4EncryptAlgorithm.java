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
import org.apache.shardingsphere.encrypt.spi.EncryptAlgorithm;
import org.apache.shardingsphere.encrypt.spi.EncryptAlgorithmMetaData;
import org.apache.shardingsphere.infra.algorithm.core.config.AlgorithmConfiguration;
import org.apache.shardingsphere.infra.algorithm.core.context.AlgorithmSQLContext;
import org.apache.shardingsphere.infra.algorithm.core.exception.AlgorithmInitializationException;
import org.apache.shardingsphere.infra.exception.ShardingSpherePreconditions;
import org.apache.shardingsphere.infra.util.props.PropertiesBuilder;
import org.apache.shardingsphere.infra.util.props.PropertiesBuilder.Property;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;

public final class SM4EncryptAlgorithm implements EncryptAlgorithm {
    
    private static final String SM4_KEY = "sm4-key";
    
    private static final String SM4_IV = "sm4-iv";
    
    private static final String SM4_MODE = "sm4-mode";
    
    private static final String SM4_PADDING = "sm4-padding";
    
    private static final String ID_KEY = "key-id";
    
    private static final String CIPHER_SUFFIX = "|^|";
    
    private static final char[] HEX_DIGITS = "0123456789abcdef".toCharArray();
    
    private static final byte[] HEX_VALUES = createHexValues();
    
    private static final int KEY_LENGTH = 16;
    
    private static final int IV_LENGTH = 16;
    
    private static final Set<String> MODES = new HashSet<>(Arrays.asList("ECB", "CBC"));
    
    private static final Set<String> PADDINGS = new HashSet<>(Arrays.asList("PKCS5Padding", "PKCS7Padding"));
    
    @Getter
    private final EncryptAlgorithmMetaData metaData = new EncryptAlgorithmMetaData(true, true, false);
    
    private Properties props;
    
    private ReusableSM4Cipher sm4Cipher;
    
    private String id;
    
    @Override
    public void init(final Properties props) {
        this.props = props;
        String sm4Mode = createSm4Mode(props);
        String sm4Padding = createSm4Padding(props);
        sm4Cipher = new ReusableSM4Cipher("SM4/" + sm4Mode + "/" + sm4Padding, createSm4Key(props), createSm4Iv(props, sm4Mode));
        id = String.valueOf(props.getProperty(ID_KEY));
    }
    
    private String createSm4Mode(final Properties props) {
        ShardingSpherePreconditions.checkState(props.containsKey(SM4_MODE), () -> new AlgorithmInitializationException(this, "%s can not be null", SM4_MODE));
        String result = String.valueOf(props.getProperty(SM4_MODE)).toUpperCase();
        ShardingSpherePreconditions.checkState(MODES.contains(result), () -> new AlgorithmInitializationException(this, "Mode must be either CBC or ECB"));
        return result;
    }
    
    private String createSm4Padding(final Properties props) {
        ShardingSpherePreconditions.checkState(props.containsKey(SM4_PADDING), () -> new AlgorithmInitializationException(this, "%s can not be null", SM4_PADDING));
        String result = String.valueOf(props.getProperty(SM4_PADDING)).toUpperCase().replace("PADDING", "Padding");
        ShardingSpherePreconditions.checkState(PADDINGS.contains(result), () -> new AlgorithmInitializationException(this, "Padding must be either PKCS5Padding or PKCS7Padding"));
        return result;
    }
    
    private byte[] createSm4Key(final Properties props) {
        ShardingSpherePreconditions.checkState(props.containsKey(SM4_KEY), () -> new AlgorithmInitializationException(this, "%s can not be null", SM4_KEY));
        byte[] result = String.valueOf(props.getProperty(SM4_KEY)).getBytes(StandardCharsets.UTF_8);
        ShardingSpherePreconditions.checkState(KEY_LENGTH == result.length, () -> new AlgorithmInitializationException(this, "Key length must be %s bytes long", KEY_LENGTH));
        return result;
    }
    
    private byte[] createSm4Iv(final Properties props, final String sm4Mode) {
        if (!"CBC".equalsIgnoreCase(sm4Mode)) {
            return new byte[0];
        }
        ShardingSpherePreconditions.checkState(props.containsKey(SM4_IV), () -> new AlgorithmInitializationException(this, "%s can not be null", SM4_IV));
        byte[] result = String.valueOf(props.getProperty(SM4_IV)).getBytes(StandardCharsets.UTF_8);
        ShardingSpherePreconditions.checkState(IV_LENGTH == result.length, () -> new AlgorithmInitializationException(this, "Iv length must be %s bytes long", IV_LENGTH));
        return result;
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
        return toHexString(sm4Cipher.encrypt(plainText.getBytes(StandardCharsets.UTF_8))) + CIPHER_SUFFIX;
    }
    
    @Override
    public Object decrypt(final Object cipherValue, final AlgorithmSQLContext algorithmSQLContext) {
        if (null == cipherValue) {
            return null;
        }
        String value = EncryptValueUtils.asString(cipherValue).trim();
        if (value.length() < CIPHER_SUFFIX.length() || !value.endsWith(CIPHER_SUFFIX)) {
            return value;
        }
        String encryptedValue = value.substring(0, value.length() - CIPHER_SUFFIX.length());
        try {
            return new String(sm4Cipher.decrypt(fromHexString(encryptedValue)), StandardCharsets.UTF_8);
        } catch (final IllegalArgumentException | GeneralSecurityException ignored) {
            return encryptedValue;
        }
    }
    
    @Override
    public AlgorithmConfiguration toConfiguration() {
        return new AlgorithmConfiguration(getType(), PropertiesBuilder.build(new Property(SM4_KEY, props.getProperty(SM4_KEY)),
                new Property(SM4_IV, props.getProperty(SM4_IV, "")), new Property(SM4_MODE, props.getProperty(SM4_MODE)),
                new Property(SM4_PADDING, props.getProperty(SM4_PADDING)), new Property(ID_KEY, props.getProperty(ID_KEY, ""))));
    }
    
    @Override
    public String getType() {
        return "SM4";
    }
    
    @Override
    public String getID() {
        return id;
    }
    
    static String toHexString(final byte[] bytes) {
        char[] result = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int value = bytes[i] & 0xFF;
            result[i * 2] = HEX_DIGITS[value >>> 4];
            result[i * 2 + 1] = HEX_DIGITS[value & 0x0F];
        }
        return new String(result);
    }
    
    static byte[] fromHexString(final String value) {
        if (0 != value.length() % 2) {
            throw new IllegalArgumentException("Hex string length must be even");
        }
        byte[] result = new byte[value.length() / 2];
        for (int i = 0; i < value.length(); i += 2) {
            result[i / 2] = (byte) (decodeHex(value.charAt(i)) << 4 | decodeHex(value.charAt(i + 1)));
        }
        return result;
    }
    
    private static byte[] createHexValues() {
        byte[] result = new byte[128];
        Arrays.fill(result, (byte) -1);
        for (int i = 0; i < 10; i++) {
            result['0' + i] = (byte) i;
        }
        for (int i = 0; i < 6; i++) {
            result['a' + i] = (byte) (10 + i);
            result['A' + i] = (byte) (10 + i);
        }
        return result;
    }
    
    private static int decodeHex(final char value) {
        if (value >= HEX_VALUES.length || HEX_VALUES[value] < 0) {
            throw new IllegalArgumentException("Invalid hex character");
        }
        return HEX_VALUES[value];
    }
}
