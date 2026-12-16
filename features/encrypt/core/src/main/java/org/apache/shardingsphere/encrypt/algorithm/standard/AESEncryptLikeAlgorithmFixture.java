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
import org.apache.shardingsphere.encrypt.like.L;
import org.apache.shardingsphere.encrypt.spi.EncryptAlgorithm;
import org.apache.shardingsphere.encrypt.spi.EncryptAlgorithmMetaData;
import org.apache.shardingsphere.infra.algorithm.core.config.AlgorithmConfiguration;
import org.apache.shardingsphere.infra.algorithm.core.context.AlgorithmSQLContext;
import org.apache.shardingsphere.infra.util.props.PropertiesBuilder;
import org.apache.shardingsphere.infra.util.props.PropertiesBuilder.Property;

import java.util.Properties;

/**
 * AES LIKE encrypt algorithm fixture.
 */
public final class AESEncryptLikeAlgorithmFixture implements EncryptAlgorithm {
    
    private static final String AES_KEY = "aes-key-value";
    
    @Getter
    private final EncryptAlgorithmMetaData metaData = new EncryptAlgorithmMetaData(false, true, true);
    
    private Properties props;
    
    private String key;
    
    private L.LikeMask likeMask;
    
    @Override
    public void init(final Properties props) {
        this.props = props;
        key = props.getProperty(AES_KEY, "");
        likeMask = key.isEmpty() ? null : L.createMask(key);
    }
    
    @Override
    public String encrypt(final Object plainValue, final AlgorithmSQLContext algorithmSQLContext) {
        if (null == plainValue) {
            return null;
        }
        String value = EncryptValueUtils.asString(plainValue);
        if (value.isEmpty()) {
            return "";
        }
        return encryptLikeValue(value);
    }
    
    private String encryptLikeValue(final String value) {
        boolean startsWithPercent = value.startsWith("%");
        boolean endsWithPercent = value.endsWith("%");
        String likeValue = trimLikePercent(value, startsWithPercent, endsWithPercent);
        if (null == key || key.isEmpty()) {
            return "";
        }
        String result = L.likeEncrypt(likeValue, likeMask);
        result = startsWithPercent ? "%" + result : result;
        return endsWithPercent ? result + "%" : result;
    }
    
    private String trimLikePercent(final String value, final boolean startsWithPercent, final boolean endsWithPercent) {
        if (startsWithPercent && endsWithPercent && value.length() >= 2) {
            return value.substring(1, value.length() - 1);
        }
        if (startsWithPercent) {
            return value.substring(1);
        }
        return endsWithPercent ? value.substring(0, value.length() - 1) : value;
    }
    
    @Override
    public Object decrypt(final Object cipherValue, final AlgorithmSQLContext algorithmSQLContext) {
        throw new UnsupportedOperationException(String.format("Algorithm `%s` is unsupported to decrypt", getType()));
    }
    
    @Override
    public AlgorithmConfiguration toConfiguration() {
        return new AlgorithmConfiguration(getType(), PropertiesBuilder.build(new Property(AES_KEY, props.getProperty(AES_KEY, ""))));
    }
    
    @Override
    public String getType() {
        return "AES.ENCRYPT.LIKE.FIXTURE";
    }
}
