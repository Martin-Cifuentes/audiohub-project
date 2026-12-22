#pragma once

// Ejemplo de integración en un plugin C++17 / JUCE (no se compila sin JUCE).
//
// 1. En AudioProcessor (miembro privado):
//    audiohub::LicenseValidator licenseValidator_{
//        audiohub::kObfuscatedEd25519PublicKey,
//        audiohub::kEd25519XorMask
//    };
//
// 2. En el constructor de AudioProcessor (nunca en processBlock):
//    licenseValidator_.validateFromDisk();
//    startTimer(5 * 60 * 1000); // juce::Timer cada 5 minutos
//
// 3. En AudioProcessor::timerCallback():
//    licenseValidator_.validateFromDisk();
//
// 4. En AudioProcessor::processBlock(juce::AudioBuffer<float>& buffer, juce::MidiBuffer&):
//    if (!licenseValidator_.isAuthorized()) {
//        // Modo Bypass elegante: audio limpio sin alterar parámetros del DAW.
//        return;
//    }
//    // ... DSP normal ...
//
// 5. En AudioProcessorEditor::paintOverChildren(juce::Graphics& g):
//    if (!processor.isLicenseAuthorized()) {
//        g.fillAll(juce::Colour::fromFloatRGBA(0.06f, 0.09f, 0.16f, 0.85f));
//        g.setColour(juce::Colours::white);
//        g.drawFittedText(
//            "Suscripcion expirada o licencia no encontrada. Abre AudioHub para activar este plugin.",
//            getLocalBounds().reduced(24),
//            juce::Justification::centred,
//            3
//        );
//    }
//    // Añade un juce::TextButton("Reintentar verificacion") que llame:
//    // processor.revalidateLicense(); repaint();
