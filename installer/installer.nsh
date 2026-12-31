!include "LogicLib.nsh"

; The service runs as LocalSystem. Standard users receive query-only access.
!define HISN_SERVICE_SDDL "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWRPWPDTLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;AU)"

!macro customInstall
  DetailPrint "Installing Hisn Windows protection service..."
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop HisnWindowsEngine'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete HisnWindowsEngine'
  Pop $0
  Sleep 1500

  ; Explicitly configure LocalSystem so machine-wide policy writes are allowed.
  nsExec::ExecToLog '"$SYSDIR\sc.exe" create HisnWindowsEngine binPath= "$INSTDIR\resources\engine\Hisn.Engine.exe" start= auto obj= LocalSystem DisplayName= "Hisn Windows Protection Engine"'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "تعذر تسجيل خدمة الحماية. لم يكتمل التثبيت."
    Abort
  ${EndIf}

  nsExec::ExecToLog '"$SYSDIR\sc.exe" description HisnWindowsEngine "Hisn Windows native protection engine"'
  Pop $0

  nsExec::ExecToLog '"$SYSDIR\sc.exe" failure HisnWindowsEngine reset= 86400 actions= restart/5000/restart/15000/restart/30000'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "تعذر إعداد الاستعادة التلقائية لخدمة الحماية."
    Abort
  ${EndIf}

  nsExec::ExecToLog '"$SYSDIR\sc.exe" failureflag HisnWindowsEngine 1'
  Pop $0

  ; Apply service ACL before starting it.
  nsExec::ExecToLog '"$SYSDIR\sc.exe" sdset HisnWindowsEngine \"D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWRPWPDTLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;AU)\"'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "تعذر تأمين صلاحيات خدمة الحماية. لم يكتمل التثبيت."
    Abort
  ${EndIf}

  nsExec::ExecToLog '"$SYSDIR\sc.exe" start HisnWindowsEngine'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "تعذر تشغيل خدمة الحماية. راجع سجل التثبيت؛ لم يكتمل التثبيت."
    Abort
  ${EndIf}
!macroend

!macro customUnInstall
  ; Verify through the service; never put the password in command-line arguments.
  ; Fail closed if the helper cannot reach the service.
  DetailPrint "Verifying administrator password before uninstall..."
  ExecWait '"$INSTDIR\resources\uninstall\Hisn.UninstallGuard.exe"' $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "لم يتم التحقق من كلمة المرور. تم إلغاء إزالة حصن ويندوز."
    Abort
  ${EndIf}

  DetailPrint "Stopping Hisn Windows protection service..."
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop HisnWindowsEngine'
  Pop $0
  Sleep 1500
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete HisnWindowsEngine'
  Pop $0
!macroend
