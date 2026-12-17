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

import org.apache.shardingsphere.encrypt.spi.EncryptAlgorithm;
import org.apache.shardingsphere.infra.algorithm.core.context.AlgorithmSQLContext;
import org.apache.shardingsphere.infra.spi.type.typed.TypedSPILoader;
import org.apache.shardingsphere.infra.util.props.PropertiesBuilder;
import org.apache.shardingsphere.infra.util.props.PropertiesBuilder.Property;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.mockito.Mockito.mock;

class SM4LIKEEncryptAlgorithmTest {
    
    private static final String TEXT = "张三abc";
    
    private static final String ENCRYPTED = "FhpElAFJ1FJ2FJ3|^|36f159675b1225741ffd72bf8400b9c2|^|";
    
    private static final String RAW_ENCRYPTED = "36f159675b1225741ffd72bf8400b9c2";
    
    private final AlgorithmSQLContext algorithmSQLContext = mock(AlgorithmSQLContext.class);
    
    private EncryptAlgorithm encryptAlgorithm;
    
    @BeforeEach
    void setUp() {
        encryptAlgorithm = TypedSPILoader.getService(EncryptAlgorithm.class, "SM4_LIKE", PropertiesBuilder.build(new Property("sm4-key", "0123456789abcdef"),
                new Property("sm4-iv", "0123456789abcdef"), new Property("sm4-mode", "CBC"), new Property("sm4-padding", "PKCS5Padding"), new Property("key-id", "3")));
    }
    
    @Test
    void assertEncrypt() {
        assertThat(encryptAlgorithm.encrypt(TEXT, algorithmSQLContext), is(ENCRYPTED));
    }
    
    @Test
    void assertDecrypt() {
        assertThat(encryptAlgorithm.decrypt(ENCRYPTED, algorithmSQLContext), is(TEXT));
    }
    
    @Test
    void assertDecryptWithoutWrapper() {
        assertThat(encryptAlgorithm.decrypt(RAW_ENCRYPTED, algorithmSQLContext), is(TEXT));
    }
    
    @Test
    void assertDecryptAfterInvalidValue() {
        assertThat(encryptAlgorithm.decrypt("|^|00|^|", algorithmSQLContext), is("00"));
        assertThat(encryptAlgorithm.decrypt(ENCRYPTED, algorithmSQLContext), is(TEXT));
    }
    
    @Test
    void assertEncryptConcurrently() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(8);
        try {
            List<Future<String>> futures = new ArrayList<>(64);
            for (int i = 0; i < 64; i++) {
                futures.add(executorService.submit(() -> (String) encryptAlgorithm.encrypt(TEXT, algorithmSQLContext)));
            }
            for (Future<String> each : futures) {
                assertThat(each.get(), is(ENCRYPTED));
            }
        } finally {
            executorService.shutdownNow();
        }
    }
    
    @Test
    void assertDecryptConcurrently() throws Exception {
        ExecutorService executorService = Executors.newFixedThreadPool(8);
        try {
            List<Future<String>> futures = new ArrayList<>(64);
            for (int i = 0; i < 64; i++) {
                futures.add(executorService.submit(() -> (String) encryptAlgorithm.decrypt(ENCRYPTED, algorithmSQLContext)));
            }
            for (Future<String> each : futures) {
                assertThat(each.get(), is(TEXT));
            }
        } finally {
            executorService.shutdownNow();
        }
    }
}
