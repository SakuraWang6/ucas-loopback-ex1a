import Darwin
import Foundation

let arguments = Array(CommandLine.arguments.dropFirst())
switch arguments.first {
case "--self-test" where arguments.count == 1:
    do {
        try runSelfTest()
    } catch {
        FileHandle.standardError.write(Data("自检失败 \(error.localizedDescription)\n".utf8))
        exit(EXIT_FAILURE)
    }
case "--record-demo" where arguments.count == 2:
    let directory = URL(fileURLWithPath: arguments[1], isDirectory: true)
    exit(runInterface(demoDirectory: directory))
case nil:
    exit(runInterface())
default:
    FileHandle.standardError.write(Data("用法 LoopbackScope [--self-test | --record-demo 目录]\n".utf8))
    exit(EX_USAGE)
}
