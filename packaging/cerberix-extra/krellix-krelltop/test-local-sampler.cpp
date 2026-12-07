// Compile as a shared library and preload into the actual packaged client.
#include <QApplication>
#include <QTimer>
#include <QWidget>

#include <cstdio>

namespace {
void checkSampler()
{
    if (!qEnvironmentVariableIsSet("KRELLTOP_TEST"))
        return;
    QTimer::singleShot(500, qApp, [] {
        for (auto *window : QApplication::topLevelWidgets()) {
            for (auto *widget : window->findChildren<QWidget *>()) {
                const auto tip = widget->toolTip();
                if (!tip.startsWith(QStringLiteral("KrellTop process usage")))
                    continue;
                if (!tip.contains(QStringLiteral("ps  pid 2147483647  cpu 350%")))
                    qFatal("Lost an unrelated ps process or its multi-core CPU reading");
                if (tip.contains(QStringLiteral("self-sampler")))
                    qFatal("KrellTop ranked its own sampler");
                std::puts("PASS: packaged client omitted its sampler and kept a different ps at 350%");
                qApp->exit(43);
                return;
            }
        }
        qFatal("KrellTop did not display the local process sample");
    });
}
Q_COREAPP_STARTUP_FUNCTION(checkSampler)
} // namespace
