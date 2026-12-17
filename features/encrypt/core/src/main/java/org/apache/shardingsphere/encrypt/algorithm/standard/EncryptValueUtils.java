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

import java.nio.charset.StandardCharsets;

final class EncryptValueUtils {
    
    private static final int DELIMITER_LENGTH = 3;
    
    private EncryptValueUtils() {
    }
    
    static String asString(final Object value) {
        if (null == value) {
            return null;
        }
        if (value instanceof byte[]) {
            return new String((byte[]) value, StandardCharsets.UTF_8);
        }
        return value.toString();
    }
    
    static String extractCipherValue(final String value) {
        int start = findDelimiter(value, 0);
        if (start < 0) {
            return value;
        }
        int payloadStart = start + DELIMITER_LENGTH;
        if (payloadStart >= value.length()) {
            return value;
        }
        int end = findDelimiter(value, payloadStart);
        return end < 0 ? value.substring(payloadStart) : value.substring(payloadStart, end);
    }
    
    private static int findDelimiter(final String value, final int fromIndex) {
        for (int i = value.indexOf('|', fromIndex); i >= 0 && i + 2 < value.length(); i = value.indexOf('|', i + 1)) {
            if ('^' == value.charAt(i + 1) && '|' == value.charAt(i + 2)) {
                return i;
            }
        }
        return -1;
    }
}
