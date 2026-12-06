// Build as a shared library and preload into the packaged Qt client.
#include <QApplication>
#include <QCheckBox>
#include <QDeadlineTimer>
#include <QHostAddress>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTimer>

namespace {
void startTest()
{
    if (!qEnvironmentVariableIsSet("KRELLHEALTH_TEST"))
        return;
    const int port = qEnvironmentVariableIntValue("KRELLHEALTH_TEST_PORT");
    if (port) {
        auto *server = new QTcpServer(qApp);
        if (!server->listen(QHostAddress::LocalHost, port))
            qFatal("Cannot start the remote fixture");
        QObject::connect(server, &QTcpServer::newConnection, server, [server] {
            auto *peer = server->nextPendingConnection();
            peer->write(R"({"type":"hello","hostname":"health-fixture"})" "\n");
            peer->write(R"({"type":"sample","uptime":123,"health":{"warnings":1,"findings":[{"severity":"warning","title":"Fixture remote warning","detail":"Only from server"}]}})" "\n");
        });
    }
    QTimer::singleShot(500, qApp, [port] {
        QWidget *mainWindow = nullptr;
        for (auto *widget : QApplication::topLevelWidgets()) {
            if (widget->isVisible() && widget->windowTitle() == QStringLiteral("krellix"))
                mainWindow = widget;
        }
        if (!mainWindow || !QMetaObject::invokeMethod(mainWindow, "showSettings"))
            qFatal("Cannot open the packaged client's Settings");
        QCheckBox *toggle = nullptr;
        for (auto *box : mainWindow->findChildren<QCheckBox *>()) {
            if (box->text() == QStringLiteral("Show KrellHealth panel"))
                toggle = box;
        }
        if (!toggle || toggle->isChecked())
            qFatal("Expected an initially disabled KrellHealth toggle");

        const QString expected = port ? QStringLiteral("Fixture remote warning")
            : qEnvironmentVariable("KRELLHEALTH_TEST_EXPECT", "No active warnings");
        toggle->setChecked(true);
        auto *timer = new QTimer(mainWindow);
        QObject::connect(timer, &QTimer::timeout, mainWindow,
                         [mainWindow, toggle, expected, timer, stage = 0,
                          deadline = QDeadlineTimer(7000)]() mutable {
            if (deadline.hasExpired())
                qFatal("KrellHealth stage %d did not show expected status: %s",
                       stage, qPrintable(expected));
            QString tooltip;
            int visible = 0;
            for (auto *widget : mainWindow->findChildren<QWidget *>()) {
                if (widget->isVisible()
                    && widget->toolTip().startsWith(QStringLiteral("KrellHealth checks:"))) {
                    tooltip = widget->toolTip();
                    ++visible;
                }
            }
            if (visible > 1)
                qFatal("Duplicate KrellHealth panels");
            if (stage == 1 && !visible) {
                stage = 2;
                toggle->setChecked(true);
            } else if (stage != 1 && visible == 1 && tooltip.contains(expected)) {
                if (tooltip.contains(QStringLiteral("-- No entries --")))
                    qFatal("Empty journal was reported as an error");
                if (stage == 0) {
                    stage = 1;
                    toggle->setChecked(false);
                } else {
                    qInfo("PASS: live KrellHealth on/off/on: %s", qPrintable(expected));
                    timer->stop();
                    qApp->quit();
                }
            }
        });
        timer->start(50);
    });
}
Q_COREAPP_STARTUP_FUNCTION(startTest)
} // namespace
