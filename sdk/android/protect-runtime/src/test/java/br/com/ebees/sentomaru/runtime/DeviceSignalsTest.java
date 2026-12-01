package br.com.ebees.sentomaru.runtime;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import org.junit.Test;

/** `device-signals`: the list is all-or-nothing, in catalog order, and never throws. */
public class DeviceSignalsTest {
    @Test public void keepsTheCatalogOrderWhateverTheValueOrder() {
        assertEquals(Arrays.asList("app_debuggable", "root_artifacts"), SentomaruRuntime.parseDeviceSignals("root_artifacts,app_debuggable"));
        assertEquals(Arrays.asList(SentomaruRuntime.DEVICE_SIGNAL_IDS), SentomaruRuntime.parseDeviceSignals(String.join(",", SentomaruRuntime.DEVICE_SIGNAL_IDS)));
    }

    @Test public void aPartlyInvalidListIsNotUsed() {
        for (String bad : new String[] {null, "", ",", "app_debuggable,", ",app_debuggable", "app_debuggable,app_debuggable", "app_debuggable,not_a_signal",
                "APP_DEBUGGABLE", " app_debuggable", "a".repeat(513)}) {
            assertEquals(String.valueOf(bad), Collections.emptyList(), SentomaruRuntime.parseDeviceSignals(bad));
        }
    }

    @Test public void theListIsRecordedOnce() {
        SentomaruRuntime.initializeDeviceSignals(null);
        assertTrue(SentomaruRuntime.deviceSignals().isEmpty());
        SentomaruRuntime.initializeDeviceSignals("emulator_indicated");
        assertEquals(Collections.singletonList("emulator_indicated"), SentomaruRuntime.deviceSignals());
        SentomaruRuntime.initializeDeviceSignals("root_artifacts");
        assertEquals(Collections.singletonList("emulator_indicated"), SentomaruRuntime.deviceSignals());
    }
}
