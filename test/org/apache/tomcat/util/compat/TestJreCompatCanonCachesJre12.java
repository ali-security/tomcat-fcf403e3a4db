/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.compat;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

/**
 * Tests the CVE-2024-56337 canonical file name cache handling in {@link Jre12Compat} on Java 12 and later, where the
 * cache is disabled by default (Java 12 to 20) or has been removed (Java 21).
 */
public class TestJreCompatCanonCachesJre12 {

    @Test
    public void testCanonCachesDisabledByDefault() {
        Assume.assumeTrue(isClassAvailable("java.text.CompactNumberFormat"));
        Assume.assumeFalse(TesterCanonCaches.isUseCanonCachesSetOnCommandLine());

        JreCompat jreCompat = JreCompat.getInstance();
        Assert.assertTrue(jreCompat instanceof Jre12Compat);
        // Java 12 to 20 disable the cache by default and Java 21 removed it
        Assert.assertTrue(jreCompat.isCanonCachesDisabled());
    }


    @Test
    public void testCanonCachesRemovedInJava21() {
        Assume.assumeTrue(isClassAvailable("java.util.SequencedCollection"));

        JreCompat jreCompat = JreCompat.getInstance();
        Assert.assertTrue(jreCompat.isCanonCachesDisabled());
        // There is no cache left to disable so no reflection on java.io.FileSystem is attempted
        Assert.assertTrue(jreCompat.disableCanonCaches());
    }


    private static boolean isClassAvailable(String className) {
        try {
            Class.forName(className);
            return true;
        } catch (ClassNotFoundException e) {
            return false;
        }
    }
}
