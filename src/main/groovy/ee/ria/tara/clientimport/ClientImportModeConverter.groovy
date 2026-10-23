package ee.ria.tara.clientimport

import org.aeonbits.owner.Converter

import java.lang.reflect.Method

class ClientImportModeConverter implements Converter<ClientImportMode> {

    @Override
    ClientImportMode convert(Method method, String input) {
        ClientImportMode mode = ClientImportMode.values().find { it.name().equalsIgnoreCase(input.trim()) }
        if (mode == null) {
            throw new IllegalArgumentException("Unknown test.clientImport value '${input}', expected " +
                    ClientImportMode.values()*.name()*.toLowerCase().join(", "))
        }
        return mode
    }
}
